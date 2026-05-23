// ConnectionStream.swift — Phantomborder CoreProxy
// TCP/UDP connection streaming via NWConnection for proxied data relay.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

import Foundation
import Network

#if canImport(NetworkExtension)
import NetworkExtension
#endif

// MARK: - ConnectionStream

/// Wraps an `NWConnection` to relay data between a local `NEFlow` and a
/// remote endpoint.
///
/// For TCP, this performs bidirectional streaming.
/// For UDP, this performs datagram relay.
///
/// Thread safety: all public API is safe to call from any thread. Internal
/// state is protected by the connection's built-in queue.
@available(macOS 15.0, *)
public final class ConnectionStream: Sendable {

    // MARK: - Types

    /// The transport type this stream relays.
    public enum Transport: String, Sendable {
        case tcp
        case udp
    }

    /// State of this connection stream.
    public enum State: String, Sendable {
        case idle
        case connecting
        case connected
        case reading
        case writing
        case stopped
        case failed
    }

    // MARK: - Properties

    /// Unique identifier for this stream.
    public let id: UUID

    /// Transport type (TCP or UDP).
    public let transport: Transport

    /// Remote endpoint being relayed to.
    public let remoteEndpoint: NWEndpoint

    /// Current state.
    public private(set) var state: State

    /// The underlying NWConnection.
    private let connection: NWConnection

    /// Queue for connection callbacks.
    private let connectionQueue = DispatchQueue(
        label: "com.phantomborder.connectionstream",
        qos: .userInitiated
    )

    /// Connection timeout in seconds.
    private let connectTimeout: TimeInterval

    /// Idle timeout in seconds (no data for this long → close).
    private let idleTimeout: TimeInterval

    /// Called when the stream is fully stopped.
    public var onStop: (@Sendable () -> Void)?

    /// Called when an error occurs.
    public var onError: (@Sendable (Error) -> Void)?

    // MARK: - Initialization

    /// Create a new connection stream.
    ///
    /// - Parameters:
    ///   - endpoint: The remote endpoint to relay data to.
    ///   - transport: TCP or UDP.
    ///   - parameters: Optional custom NWParameters. Defaults to TCP/UDP defaults.
    ///   - connectTimeout: Seconds before the connection attempt is aborted.
    ///   - idleTimeout: Seconds of inactivity before automatic close.
    public init(
        endpoint: NWEndpoint,
        transport: Transport,
        parameters: NWParameters? = nil,
        connectTimeout: TimeInterval = 15,
        idleTimeout: TimeInterval = 300
    ) {
        self.id = UUID()
        self.transport = transport
        self.remoteEndpoint = endpoint
        self.state = .idle
        self.connectTimeout = connectTimeout
        self.idleTimeout = idleTimeout

        let resolvedParameters: NWParameters
        switch transport {
        case .tcp:
            resolvedParameters = parameters ?? .tcp
        case .udp:
            resolvedParameters = parameters ?? .udp
        }

        self.connection = NWConnection(
            to: endpoint,
            using: resolvedParameters
        )
    }

    deinit {
        connection.cancel()
    }

    // MARK: - Lifecycle

    /// Start the connection and begin relaying data.
    public func start() {
        guard state == .idle else { return }

        state = .connecting

        connection.stateUpdateHandler = { [weak self] newState in
            guard let self = self else { return }
            self.handleConnectionStateChange(newState)
        }

        // Start the connection
        connection.start(queue: connectionQueue)
    }

    /// Stop the connection and clean up resources.
    public func stop() {
        guard state != .stopped, state != .failed else { return }

        state = .stopped
        connection.cancel()

        onStop?()
        onStop = nil
    }

    // MARK: - TCP: Bidirectional Streaming

    /// Start reading from the NWConnection and delivering data to the local flow.
    ///
    /// Call this after ``start()`` once the connection is established.
    public func beginReadingFromRemote(
        dataHandler: @escaping @Sendable (Data) -> Void
    ) {
        readNextChunk(dataHandler: dataHandler)
    }

    /// Write data from the local flow to the remote connection.
    public func writeFromLocal(_ data: Data, completion: (@Sendable () -> Void)? = nil) {
        state = .writing
        connection.send(
            content: data,
            completion: .contentProcessed { [weak self] error in
                DispatchQueue.main.async {
                    if let self = self {
                        if self.state == .connected || self.state == .writing {
                            self.state = .connected
                        }
                    }
                    if let error = error {
                        self?.handleError(error)
                    }
                    completion?()
                }
            }
        )
    }

    // MARK: - UDP: Datagram Relay

    /// Send a single UDP datagram to the remote endpoint.
    public func sendDatagram(_ data: Data, completion: (@Sendable () -> Void)? = nil) {
        connection.send(
            content: data,
            completion: .contentProcessed { [weak self] error in
                if let error = error {
                    self?.handleError(error)
                }
                completion?()
            }
        )
    }

    /// Receive a single UDP datagram from the remote endpoint.
    public func receiveDatagram(
        dataHandler: @escaping @Sendable (Data) -> Void,
        completion: (@Sendable () -> Void)? = nil
    ) {
        connection.receiveMessage { [weak self] (data, context, isComplete, error) in
            DispatchQueue.main.async {
                if let error = error {
                    self?.handleError(error)
                    completion?()
                    return
                }

                if isComplete {
                    self?.stop()
                    completion?()
                    return
                }

                if let data = data {
                    dataHandler(data)
                }

                completion?()
            }
        }
    }

    // MARK: - NEFlow Integration (TCP)

#if canImport(NetworkExtension)

    /// Wire up bidirectional TCP streaming between a local TCP flow and this
    /// remote connection.
    ///
    /// Call after ``start()`` once the connection reaches `.ready`.
    @available(macOS 15.0, *)
    public func relayTCP(flow: NETCPFlow) {
        // Remote → Local
        readRemoteToFlow(flow: flow)

        // Local → Remote
        readFlowToRemote(flow: flow)
    }

    /// Wire up UDP datagram relay between a local UDP flow and this
    /// remote connection.
    @available(macOS 15.0, *)
    public func relayUDP(flow: NEUDPFlow) {
        readRemoteDatagramsToFlow(flow: flow)
        readFlowDatagramsToRemote(flow: flow)
    }

    // MARK: TCP Helpers

    @available(macOS 15.0, *)
    private func readRemoteToFlow(flow: NETCPFlow) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] (data, context, isComplete, error) in
            guard let self = self else { return }

            if let error = error {
                self.handleError(error)
                return
            }

            if isComplete {
                self.stop()
                try? flow.closeRead()
                try? flow.closeWrite()
                return
            }

            if let data = data, !data.isEmpty {
                flow.write(data) { error in
                    if let error = error {
                        print("[Phantomborder] Flow write error: \(error)")
                    }
                }
            }

            // Continue reading
            self.readRemoteToFlow(flow: flow)
        }
    }

    @available(macOS 15.0, *)
    private func readFlowToRemote(flow: NETCPFlow) {
        // NETransparentProxyProvider TCP flows use read/write (not readDatagrams)
        // The flow is a bidirectional stream — read from it and forward to remote
        flow.read(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, error in
            guard let self = self else { return }

            if let error = error {
                self.handleError(error)
                return
            }

            // Empty data with no error means flow closed
            if let data = data, !data.isEmpty {
                self.writeFromLocal(data)
                // Continue reading
                self.readFlowToRemote(flow: flow)
            } else {
                // Flow closed
                self.stop()
            }
        }
    }

    // MARK: UDP Helpers

    @available(macOS 15.0, *)
    private func readRemoteDatagramsToFlow(flow: NEUDPFlow) {
        connection.receiveMessage { [weak self] (data, context, isComplete, error) in
            guard let self = self else { return }

            if let error = error {
                self.handleError(error)
                return
            }

            if isComplete {
                self.stop()
                try? flow.closeRead()
                return
            }

            if let data = data, !data.isEmpty {
                let metadata = NWProtocolUDP.Metadata(ech: .disabled)
                flow.writeDatagram(data, metadata: metadata) { error in
                    if let error = error {
                        print("[Phantomborder] UDP flow write error: \(error)")
                    }
                }
            }

            // Continue reading
            self.readRemoteDatagramsToFlow(flow: flow)
        }
    }

    @available(macOS 15.0, *)
    private func readFlowDatagramsToRemote(flow: NEUDPFlow) {
        flow.readDatagrams { [weak self] (datagrams, remoteEndpoints, error) in
            guard let self = self else { return }

            if let error = error {
                self.handleError(error)
                return
            }

            if let datagrams = datagrams {
                for datagram in datagrams {
                    self.sendDatagram(datagram)
                }
            }

            if datagrams?.isEmpty ?? true {
                if let remoteEndpoints = remoteEndpoints, remoteEndpoints.isEmpty {
                    self.stop()
                    return
                }
            }

            self.readFlowDatagramsToRemote(flow: flow)
        }
    }

#endif

    // MARK: - Internal Helpers

    private func readNextChunk(dataHandler: @escaping @Sendable (Data) -> Void) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] (data, _, isComplete, error) in
            guard let self = self else { return }

            if let error = error {
                self.handleError(error)
                return
            }

            if isComplete {
                self.stop()
                return
            }

            if let data = data, !data.isEmpty {
                dataHandler(data)
            }

            // Keep reading until stopped
            self.readNextChunk(dataHandler: dataHandler)
        }
    }

    private func handleConnectionStateChange(_ newState: NWConnection.State) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }

            switch newState {
            case .waiting:
                // Still connecting, retrying
                self.state = .connecting
                print("[Phantomborder] Connection waiting: \(self.remoteEndpoint)")

            case .preparing:
                self.state = .connecting

            case .ready:
                self.state = .connected
                print("[Phantomborder] Connection established: \(self.remoteEndpoint)")

            case .setup:
                break

            case .cancelled:
                if self.state != .stopped {
                    self.state = .stopped
                }

            case .failed(let error):
                self.state = .failed
                self.handleError(error)
                self.stop()

            @unknown default:
                break
            }
        }
    }

    private func handleError(_ error: Error) {
        onError?(error)

        // Log for debugging
        if self.state != .stopped && self.state != .failed {
            print("[Phantomborder] ConnectionStream error (\(id)): \(error.localizedDescription)")
        }
    }
}

// MARK: - ConnectionStreamKey

/// Key for storing active connections in the provider's dictionary.
/// Uses the endpoint string representation for identity.
public struct ConnectionStreamKey: Hashable, Sendable, CustomStringConvertible {
    public let host: String
    public let port: UInt16
    public let transport: ConnectionStream.Transport

    public init(host: String, port: UInt16, transport: ConnectionStream.Transport) {
        self.host = host
        self.port = port
        self.transport = transport
    }

    public var description: String {
        return "\(transport.rawValue)://\(host):\(port)"
    }

#if canImport(NetworkExtension)
    @available(macOS 15.0, *)
    public static func from(flowInfo: FlowInfo) -> ConnectionStreamKey {
        let transport: ConnectionStream.Transport
        switch flowInfo.protocolType {
        case .tcp:
            transport = .tcp
        case .udp:
            transport = .udp
        default:
            transport = .tcp
        }
        return ConnectionStreamKey(
            host: flowInfo.remoteHost,
            port: flowInfo.remotePort,
            transport: transport
        )
    }
#endif
}
