// ProxyChainRotator.swift — Cycles through SOCKS5/HTTP proxy endpoints
// Implements rotation strategies: per-request, per-N-requests, timed, per-session

import Foundation
import CoreProxy
import Collections

/// Errors that can occur during proxy rotation
public enum ProxyRotationError: Error, Sendable, LocalizedError {
    case noEndpointsAvailable
    case endpointUnreachable(endpoint: ProxyEndpoint)
    case allEndpointsExhausted
    case invalidConfiguration

    public var errorDescription: String? {
        switch self {
        case .noEndpointsAvailable:
            return "No proxy endpoints configured"
        case .endpointUnreachable(let ep):
            return "Proxy endpoint unreachable: \(ep.description)"
        case .allEndpointsExhausted:
            return "All proxy endpoints exhausted without a working connection"
        case .invalidConfiguration:
            return "Invalid proxy rotation configuration"
        }
    }
}

/// Actor that manages proxy endpoint rotation
public actor ProxyChainRotator: Sendable {
    // MARK: - State

    /// All configured proxy endpoints
    private var endpoints: [ProxyEndpoint]

    /// Current rotation configuration
    private var config: ProxyRotationConfig

    /// The currently active endpoint
    private var currentEndpoint: ProxyEndpoint?

    /// Index into the shuffled endpoint order
    private var shuffledOrder: [UUID]

    /// Current position in shuffled order
    private var orderIndex: Int = 0

    /// Request counter for per-N-requests strategy
    private var requestCount: Int = 0

    /// The last used endpoint ID (to avoid repeats when avoidLastUsed is true)
    private var lastUsedEndpointID: UUID?

    /// Health status of each endpoint
    private var endpointHealth: [UUID: EndpointHealth] = [:]

    /// Timer reference for timed rotation
    private var rotationTimer: Timer?

    /// Callback when rotation occurs
    private var onRotation: (@Sendable (RotationEvent) -> Void)?

    // MARK: - Health Tracking

    public struct EndpointHealth: Sendable, Codable {
        public var successCount: Int
        public var failureCount: Int
        public var lastSuccess: Date?
        public var lastFailure: Date?
        public var averageLatencyMs: Double?
        public var isReachable: Bool

        public init(
            successCount: Int = 0,
            failureCount: Int = 0,
            lastSuccess: Date? = nil,
            lastFailure: Date? = nil,
            averageLatencyMs: Double? = nil,
            isReachable: Bool = true
        ) {
            self.successCount = successCount
            self.failureCount = failureCount
            self.lastSuccess = lastSuccess
            self.lastFailure = lastFailure
            self.averageLatencyMs = averageLatencyMs
            self.isReachable = isReachable
        }

        public var failureRate: Double {
            let total = successCount + failureCount
            guard total > 0 else { return 0 }
            return Double(failureCount) / Double(total)
        }
    }

    // MARK: - Init

    public init(
        endpoints: [ProxyEndpoint],
        config: ProxyRotationConfig = ProxyRotationConfig(),
        onRotation: (@Sendable (RotationEvent) -> Void)? = nil
    ) {
        precondition(!endpoints.isEmpty, "ProxyChainRotator requires at least one endpoint")
        self.endpoints = endpoints
        self.config = config
        self.shuffledOrder = endpoints.map(\.id)
        self.onRotation = onRotation

        // Initialize health for all endpoints
        for ep in endpoints {
            self.endpointHealth[ep.id] = EndpointHealth()
        }

        if config.shuffleEndpoints {
            self.shuffledOrder.shuffle()
        }
    }

    // MARK: - Configuration

    /// Update the list of proxy endpoints
    public func updateEndpoints(_ endpoints: [ProxyEndpoint]) {
        guard !endpoints.isEmpty else { return }
        self.endpoints = endpoints
        rebuildShuffledOrder()

        // Add health tracking for new endpoints
        for ep in endpoints {
            if endpointHealth[ep.id] == nil {
                endpointHealth[ep.id] = EndpointHealth()
            }
        }
    }

    /// Update rotation configuration
    public func updateConfig(_ config: ProxyRotationConfig) {
        let oldStrategy = self.config.strategy
        self.config = config

        // Restart timer if strategy changed to timed
        if config.strategy == .timed && oldStrategy != .timed {
            startTimedRotation()
        } else if config.strategy != .timed {
            stopTimedRotation()
        }

        if config.shuffleEndpoints {
            rebuildShuffledOrder()
        }
    }

    /// Update rotation callback
    public func setRotationHandler(_ handler: (@Sendable (RotationEvent) -> Void)?) {
        self.onRotation = handler
    }

    // MARK: - Get Current Endpoint

    /// Get the current proxy endpoint. Triggers rotation if strategy demands it.
    public func currentProxy() throws -> ProxyEndpoint {
        // Select new endpoint based on strategy
        switch config.strategy {
        case .perRequest:
            return try rotate(trigger: .perRequest)
        case .perNRequests:
            requestCount += 1
            if requestCount >= config.requestThreshold {
                requestCount = 0
                return try rotate(trigger: .requestThreshold)
            }
        case .timed:
            break // Timer handles rotation
        case .perSession:
            if currentEndpoint == nil {
                return try rotate(trigger: .sessionStart)
            }
        }

        guard let current = currentEndpoint else {
            return try rotate(trigger: .sessionStart)
        }

        return current
    }

    /// Get current endpoint without triggering rotation
    public func peekCurrentProxy() -> ProxyEndpoint? {
        return currentEndpoint
    }

    // MARK: - Manual Rotation

    /// Force-rotate to a new proxy endpoint
    @discardableResult
    public func rotate(trigger: RotationEvent.RotationTrigger) throws -> ProxyEndpoint {
        let oldID = currentEndpoint?.id
        let oldDNS: UUID? = nil // DNS rotation handled by DNSRotator

        let newEndpoint = try selectNextEndpoint()
        currentEndpoint = newEndpoint
        lastUsedEndpointID = newEndpoint.id

        let event = RotationEvent(
            trigger: trigger,
            previousProxyID: oldID,
            newProxyID: newEndpoint.id
        )
        onRotation?(event)

        return newEndpoint
    }

    /// Force rotation to a specific endpoint
    public func forceEndpoint(_ endpoint: ProxyEndpoint) throws {
        guard endpoints.contains(where: { $0.id == endpoint.id }) else {
            throw ProxyRotationError.noEndpointsAvailable
        }
        let oldID = currentEndpoint?.id
        currentEndpoint = endpoint
        lastUsedEndpointID = endpoint.id
        orderIndex = shuffledOrder.firstIndex(of: endpoint.id) ?? 0

        onRotation?(RotationEvent(
            trigger: .manual,
            previousProxyID: oldID,
            newProxyID: endpoint.id
        ))
    }

    // MARK: - Health Reporting

    /// Report a successful connection to an endpoint
    public func reportSuccess(endpointID: UUID, latencyMs: Double) {
        guard var health = endpointHealth[endpointID] else { return }
        health.successCount += 1
        health.lastSuccess = Date()
        health.isReachable = true
        // Exponential moving average
        if let existing = health.averageLatencyMs {
            health.averageLatencyMs = existing * 0.8 + latencyMs * 0.2
        } else {
            health.averageLatencyMs = latencyMs
        }
        endpointHealth[endpointID] = health
    }

    /// Report a failed connection to an endpoint
    public func reportFailure(endpointID: UUID) {
        guard var health = endpointHealth[endpointID] else { return }
        health.failureCount += 1
        health.lastFailure = Date()
        // Mark as unreachable if 3+ consecutive failures
        if health.failureRate > 0.7 && health.failureCount >= 3 {
            health.isReachable = false
        }
        endpointHealth[endpointID] = health
    }

    /// Reset health for an endpoint (e.g., after network change)
    public func resetHealth(endpointID: UUID) {
        endpointHealth[endpointID] = EndpointHealth()
    }

    /// Get health status for all endpoints
    public func getAllHealth() -> [UUID: EndpointHealth] {
        return endpointHealth
    }

    /// Get the best performing endpoint (lowest average latency, reachable)
    public func getBestEndpoint() -> ProxyEndpoint? {
        let reachable = endpoints.filter { endpointHealth[$0.id]?.isReachable ?? true }
        return reachable.min {
            (endpointHealth[$0.id]?.averageLatencyMs ?? .infinity) <
            (endpointHealth[$1.id]?.averageLatencyMs ?? .infinity)
        }
    }

    // MARK: - Timer-Based Rotation

    private func startTimedRotation() {
        stopTimedRotation()
        rotationTimer = Timer.scheduledTimer(
            withTimeInterval: config.intervalSeconds,
            repeats: true
        ) { [weak self] _ in
            Task { [weak self] in
                await self?.timedRotationTick()
            }
        }
    }

    private func stopTimedRotation() {
        rotationTimer?.invalidate()
        rotationTimer = nil
    }

    private func timedRotationTick() {
        guard config.strategy == .timed else { return }
        try? rotate(trigger: .timer)
    }

    // MARK: - Internal

    private func selectNextEndpoint() throws -> ProxyEndpoint {
        let reachableEndpoints = endpoints.filter {
            endpointHealth[$0.id]?.isReachable ?? true
        }

        guard !reachableEndpoints.isEmpty else {
            // If all marked unreachable, try them all anyway (network might be back)
            guard !endpoints.isEmpty else {
                throw ProxyRotationError.noEndpointsAvailable
            }
            return selectFromPool(endpoints)
        }

        return selectFromPool(reachableEndpoints)
    }

    private func selectFromPool(_ pool: [ProxyEndpoint]) -> ProxyEndpoint {
        // Weighted random selection
        let totalWeight = pool.reduce(0) { $0 + $1.weight }
        var random = Double.random(in: 0..<Double(totalWeight))
        var selected = pool[0]

        for endpoint in pool {
            random -= Double(endpoint.weight)
            if random <= 0 {
                selected = endpoint
                break
            }
        }

        // Avoid last used if configured
        if config.avoidLastUsed,
           pool.count > 1,
           selected.id == lastUsedEndpointID {
            let alternatives = pool.filter { $0.id != lastUsedEndpointID }
            if !alternatives.isEmpty {
                selected = alternatives.randomElement()!
            }
        }

        return selected
    }

    private func rebuildShuffledOrder() {
        shuffledOrder = endpoints.map(\.id)
        if config.shuffleEndpoints {
            shuffledOrder.shuffle()
        }
        orderIndex = 0
    }

    /// Reset rotation state for new session
    public func resetForNewSession() {
        requestCount = 0
        currentEndpoint = nil
        lastUsedEndpointID = nil
        rebuildShuffledOrder()
        if config.strategy == .timed {
            startTimedRotation()
        }
    }

    deinit {
        stopTimedRotation()
    }
}
