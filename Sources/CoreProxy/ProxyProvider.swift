// ProxyProvider.swift — Phantomborder CoreProxy
// The main NETransparentProxyProvider subclass for macOS transparent proxying.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

import Foundation
import Network
import os

#if canImport(NetworkExtension)
import NetworkExtension
#endif

// MARK: - PhantomProxyProvider

/// Transparent proxy provider that intercepts all system traffic,
/// evaluates it against the firewall rule engine, and either proxies,
/// blocks, or passes through each flow.
///
/// This is the system-facing entry point for the Network Extension framework.
@available(macOS 15.0, *)
public final class PhantomProxyProvider: NETransparentProxyProvider {

    // MARK: - Logging

    private let logger = Logger(
        subsystem: "com.phantomborder.proxy",
        category: "PhantomProxyProvider"
    )

    // MARK: - State

    /// Active connections keyed by their endpoint identity.
    private var activeConnections: [ConnectionStreamKey: ConnectionStream] = [:]

    /// Current provider configuration.
    private var currentConfig: ProviderConfig

    /// Config store for reading/writing shared container config.
    private let configStore: ProviderConfigStore

    /// Decision handler for evaluating flows against rules.
    private let decisionHandler: any TrafficDecisionHandler

    /// Serial queue for protecting mutable state.
    private let providerQueue = DispatchQueue(
        label: "com.phantomborder.provider",
        qos: .userInitiated
    )

    // MARK: - Initialization

    public override init() {
        self.configStore = ProviderConfigStore()
        self.decisionHandler = DefaultTrafficDecisionHandler()
        self.currentConfig = ProviderConfig()

        super.init()
    }

    // MARK: - NETransparentProxyProvider Lifecycle

    /// Start the transparent proxy.
    ///
    /// Reads configuration from the shared container, sets up the rule engine,
    /// and begins accepting intercepted flows.
    public override func startProxy(
        options: [String: Any]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        logger.info("PhantomProxyProvider starting...")

        // Load config from shared container
        let config = configStore.loadConfig()
        currentConfig = config

        if config.logLevel == .debug || config.logLevel == .trace {
            logger.debug("Loaded config: generation=\(config.generation), enabled=\(config.proxyEnabled)")
        }

        // Start monitoring for config changes
        configStore.onConfigChanged = { [weak self] newConfig in
            self?.handleConfigUpdate(newConfig)
        }
        configStore.startMonitoring()

        logger.info("PhantomProxyProvider started successfully (generation \(config.generation))")
        completionHandler(nil)
    }

    /// Stop the transparent proxy and gracefully shut down all connections.
    public override func stopProxy(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("PhantomProxyProvider stopping (reason: \(String(describing: reason)))")

        // Stop config monitoring
        configStore.stopMonitoring()

        // Gracefully close all active connections
        providerQueue.sync {
            let connections = activeConnections.values
            activeConnections.removeAll()

            for connection in connections {
                connection.onStop = nil
                connection.onError = nil
                connection.stop()
            }
        }

        logger.info("PhantomProxyProvider stopped — \(0) active connections remaining")
        completionHandler()
    }

    // MARK: - Flow Handling (Base)

    /// Handle a new flow. Always returns `true` to intercept all traffic.
    public override func handleNewFlow(_ flow: NEFlow) -> Bool {
        // Transparent proxy always handles flows — we'll decide internally
        // whether to proxy, block, or pass direct.
        return true
    }

    // MARK: - Flow Handling (TCP)

    /// Handle a new TCP flow.
    public override func handleNewTCPFlow(_ flow: NETCPFlow) -> Bool {
        let flowInfo = FlowMetadataExtractor.extract(from: flow)

        logger.debug("New TCP flow: \(flowInfo.remoteHost):\(flowInfo.remotePort)")

        // Evaluate the flow against rules
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            let decision = await self.decisionHandler.evaluate(flow: flowInfo, config: self.currentConfig)
            self.applyDecision(decision, flow: flow, flowInfo: flowInfo)
        }

        return true
    }

    // MARK: - Flow Handling (UDP)

    /// Handle a new UDP flow.
    public override func handleNewUDPFlow(_ flow: NEUDPFlow) -> Bool {
        let flowInfo = FlowMetadataExtractor.extract(from: flow)

        logger.debug("New UDP flow: \(flowInfo.remoteHost):\(flowInfo.remotePort)")

        // Evaluate the flow against rules
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            let decision = await self.decisionHandler.evaluate(flow: flowInfo, config: self.currentConfig)
            self.applyDecision(decision, flow: flow, flowInfo: flowInfo)
        }

        return true
    }

    // MARK: - Decision Application

    /// Apply a traffic decision to a flow.
    private func applyDecision(
        _ decision: TrafficDecision,
        flow: NEFlow,
        flowInfo: FlowInfo
    ) {
        switch decision {
        case .allow(let endpoint):
            proxyFlow(flow: flow, flowInfo: flowInfo, toEndpoint: endpoint)

        case .block(let reason):
            logger.info("Blocking flow \(flowInfo.remoteHost):\(flowInfo.remotePort) — \(reason)")
            // Close the flow to drop traffic
            closeFlow(flow)

        case .direct:
            logger.debug("Direct pass-through for \(flowInfo.remoteHost):\(flowInfo.remotePort)")
            // For NETransparentProxyProvider, not opening a connection
            // and returning true means the system handles it natively.
            // No action needed — the flow proceeds unmodified.
            break
        }
    }

    // MARK: - Proxying

    /// Create a ConnectionStream to proxy the flow through the tunnel.
    private func proxyFlow(
        flow: NEFlow,
        flowInfo: FlowInfo,
        toEndpoint endpoint: String
    ) {
        // Resolve the endpoint
        let nwEndpoint: NWEndpoint
        if let ipv4 = IPv4Address(endpoint) {
            nwEndpoint = NWEndpoint.hostPort(
                host: NWEndpoint.Host.ipv4(ipv4),
                port: NWEndpoint.Port(rawValue: flowInfo.remotePort) ?? 0
            )
        } else if let ipv6 = IPv6Address(endpoint) {
            nwEndpoint = NWEndpoint.hostPort(
                host: NWEndpoint.Host.ipv6(ipv6),
                port: NWEndpoint.Port(rawValue: flowInfo.remotePort) ?? 0
            )
        } else {
            nwEndpoint = NWEndpoint.hostPort(
                host: NWEndpoint.Host(endpoint),
                port: NWEndpoint.Port(rawValue: flowInfo.remotePort) ?? 0
            )
        }

        // Determine transport
        let transport: ConnectionStream.Transport
        switch flowInfo.protocolType {
        case .tcp:
            transport = .tcp
        case .udp:
            transport = .udp
        default:
            transport = .tcp
        }

        // Optionally use tunnel endpoint instead
        let finalEndpoint: NWEndpoint
        if let tunnel = currentConfig.tunnelEndpoint {
            if let tunnelPort = NWEndpoint.Port(rawValue: tunnel.port) {
                finalEndpoint = NWEndpoint.hostPort(
                    host: NWEndpoint.Host(tunnel.host),
                    port: tunnelPort
                )
            } else {
                finalEndpoint = nwEndpoint
            }
        } else {
            finalEndpoint = nwEndpoint
        }

        let stream = ConnectionStream(
            endpoint: finalEndpoint,
            transport: transport
        )

        let key = ConnectionStreamKey.from(flowInfo: flowInfo)

        // Configure callbacks
        stream.onStop = { [weak self] in
            self?.providerQueue.async {
                self?.activeConnections.removeValue(forKey: key)
                if self?.currentConfig.logLevel == .debug || self?.currentConfig.logLevel == .trace {
                    self?.logger.debug("Connection removed: \(key)")
                }
            }
        }

        stream.onError = { [weak self] error in
            self?.logger.error("Connection error for \(key): \(error.localizedDescription)")
        }

        // Register the connection
        providerQueue.sync {
            // Close any existing connection for this key
            if let existing = activeConnections[key] {
                existing.stop()
            }
            activeConnections[key] = stream
        }

        // Start the connection
        stream.start()

        // Wire up relay once connected
        if transport == .tcp {
            if let tcpFlow = flow as? NETCPFlow {
                stream.relayTCP(flow: tcpFlow)
            }
        } else if transport == .udp {
            if let udpFlow = flow as? NEUDPFlow {
                stream.relayUDP(flow: udpFlow)
            }
        }

        logger.debug("Proxying \(flowInfo.remoteHost):\(flowInfo.remotePort) via \(finalEndpoint)")
    }

    // MARK: - Flow Closing

    /// Close a flow (drop traffic).
    private func closeFlow(_ flow: NEFlow) {
        if let tcpFlow = flow as? NETCPFlow {
            try? tcpFlow.closeRead()
            try? tcpFlow.closeWrite()
        } else if let udpFlow = flow as? NEUDPFlow {
            try? udpFlow.closeRead()
            try? udpFlow.closeWrite()
        }
    }

    // MARK: - Config Updates

    /// Handle a live config update from the main app.
    @MainActor
    private func handleConfigUpdate(_ newConfig: ProviderConfig) {
        logger.info("Config updated: generation \(newConfig.generation)")
        currentConfig = newConfig
    }
}
