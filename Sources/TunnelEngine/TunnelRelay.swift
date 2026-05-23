import Foundation
import Network

@available(macOS 15.0, *)
public enum TunnelState: Sendable, Equatable {
    case disconnected
    case connecting
    case connected
    case reconnecting
    case failed(Error?)
}

@available(macOS 15.0, *)
public final class TunnelRelay: @unchecked Sendable {
    nonisolated(unsafe) private var state: TunnelState = .disconnected
    private let stateLock = NSLock()

    private var connection: NWConnection?
    private var keepaliveTimer: Timer?
    private var reconnectTimer: Timer?
    private var reconnectAttempts: Int = 0
    private let queue = DispatchQueue(label: "com.phantomborder.tunnel-relay", qos: .userInitiated)

    private var receiveContinuation: AsyncStream<Data>.Continuation?
    private var pendingData: AsyncStream<Data> {
        AsyncStream { continuation in
            self.receiveContinuation = continuation
        }
    }

    public var currentState: TunnelState {
        stateLock.withLock { state }
    }

    public var onStateChange: (@Sendable (TunnelState) -> Void)?

    // MARK: - Connect

    public func connect(to endpoint: NWEndpoint) {
        queue.async { [weak self] in
            self?.performConnect(to: endpoint)
        }
    }

    private func performConnect(to endpoint: NWEndpoint) {
        cancelReconnectTimer()
        updateState(.connecting)

        let tlsParameters = NWParameters.tls
        tlsParameters.defaultProtocolStack.transportProtocol = NWProtocolTCP.Options()

        let connection = NWConnection(to: endpoint, using: tlsParameters)
        self.connection = connection

        connection.stateUpdateHandler = { [weak self] newState in
            guard let self else { return }
            self.queue.async {
                self.handleConnectionState(newState)
            }
        }

        connection.start(queue: queue)
    }

    private func handleConnectionState(_ connectionState: NWConnection.State) {
        switch connectionState {
        case .ready:
            reconnectAttempts = 0
            updateState(.connected)
            startKeepalive()
            beginReceiving()

        case .failed(let error):
            cancelKeepalive()
            updateState(.failed(error))
            scheduleReconnect()

        case .waiting(let error):
            // Transient — keepalive/timeout will catch staleness
            updateState(.connecting)

        case .cancelled:
            cancelKeepalive()
            updateState(.disconnected)

        default:
            break
        }
    }

    // MARK: - Disconnect

    public func disconnect() {
        queue.async { [weak self] in
            self?.performDisconnect()
        }
    }

    private func performDisconnect() {
        cancelKeepalive()
        cancelReconnectTimer()
        receiveContinuation?.finish()
        receiveContinuation = nil
        connection?.cancel()
        connection = nil
        updateState(.disconnected)
    }

    // MARK: - Send / Receive

    public func send(data: Data) {
        queue.async { [weak self] in
            guard let self, let connection = self.connection, connection.state == .ready else { return }
            connection.send(content: data, completion: .contentProcessed { error in
                if let error {
                    // Connection may have dropped; reconnection logic will handle it
                    print("[TunnelRelay] send error: \(error.localizedDescription)")
                }
            })
        }
    }

    public func receive() -> AsyncStream<Data> {
        pendingData
    }

    private func beginReceiving() {
        guard let connection else { return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] content, _, isComplete, error in
            guard let self else { return }
            self.queue.async {
                if let content, !content.isEmpty {
                    self.receiveContinuation?.yield(content)
                }
                if isComplete || error != nil {
                    if error != nil {
                        self.receiveContinuation?.finish()
                        self.receiveContinuation = nil
                    }
                    return
                }
                if connection.state == .ready {
                    self.beginReceiving()
                }
            }
        }
    }

    // MARK: - Health Monitoring

    private func startKeepalive() {
        cancelKeepalive()
        keepaliveTimer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            guard let self else { return }
            self.queue.async {
                self.sendKeepalive()
            }
        }
    }

    private func cancelKeepalive() {
        keepaliveTimer?.invalidate()
        keepaliveTimer = nil
    }

    private func sendKeepalive() {
        guard let connection, connection.state == .ready else { return }
        let probe = Data([0x00]) // minimal keepalive byte
        connection.send(content: probe, completion: .contentProcessed { _ in })
    }

    // MARK: - Reconnection

    private var lastEndpoint: NWEndpoint?

    private func scheduleReconnect() {
        cancelReconnectTimer()
        let maxAttempts = 10
        guard reconnectAttempts < maxAttempts else {
            updateState(.failed(nil))
            return
        }

        updateState(.reconnecting)
        let delay = min(pow(2.0, Double(reconnectAttempts)), 60.0) // exponential backoff, max 60s
        reconnectAttempts += 1

        reconnectTimer = Timer.scheduledTimer(withTimeInterval: delay, repeats: false) { [weak self] _ in
            guard let self, let endpoint = self.lastEndpoint else { return }
            self.queue.async {
                self.performConnect(to: endpoint)
            }
        }
    }

    private func cancelReconnectTimer() {
        reconnectTimer?.invalidate()
        reconnectTimer = nil
    }

    // MARK: - State

    private func updateState(_ newState: TunnelState) {
        stateLock.withLock { state = newState }
        onStateChange?(newState)
    }

    deinit {
        cancelKeepalive()
        cancelReconnectTimer()
        connection?.cancel()
    }
}
