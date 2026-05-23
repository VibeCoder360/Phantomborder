// TrafficDecision.swift — Phantomborder CoreProxy
// Decision types for evaluating traffic flows against firewall rules.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

import Foundation
import Network

// MARK: - TrafficDecision

/// The outcome of evaluating a network flow against the firewall rule set.
public enum TrafficDecision: Sendable, Equatable {
    /// Forward the flow through the proxy tunnel to the given endpoint.
    case allow(endpoint: String)

    /// Silently drop the flow. The provider should close the local flow.
    case block(reason: String)

    /// Let the flow pass through directly without proxying.
    case direct

    // MARK: - Helpers

    /// Whether this decision blocks traffic.
    public var isBlocked: Bool {
        if case .block = self { return true }
        return false
    }

    /// Whether this decision allows proxying.
    public var isAllowed: Bool {
        if case .allow = self { return true }
        return false
    }

    /// Whether this decision is direct passthrough.
    public var isDirect: Bool {
        if case .direct = self { return true }
        return false
    }
}

// MARK: - TrafficDecisionHandler Protocol

/// Evaluates a flow's metadata against the loaded rule set and returns
/// a ``TrafficDecision``.
///
/// Conforming types must be thread-safe; the provider may call
/// ``evaluate(flow:config:)`` from any dispatch queue.
public protocol TrafficDecisionHandler: Sendable {
    /// Evaluate the given flow info against current rules and configuration.
    ///
    /// - Parameters:
    ///   - flow: Metadata extracted from the intercepted NEFlow.
    ///   - config: Current provider configuration (may influence decisions).
    /// - Returns: A ``TrafficDecision`` indicating how to handle this flow.
    @MainActor
    func evaluate(flow: FlowInfo, config: ProviderConfig) async -> TrafficDecision
}

// MARK: - DefaultTrafficDecisionHandler

/// Default implementation that integrates with FirewallEngine rule matching.
///
/// Strategy:
/// 1. Check the built-in blocklist (hardcoded defaults for safety).
/// 2. Evaluate user-defined rules from the ``ProviderConfig``.
/// 3. Fall back to ``TrafficDecision/direct`` (no proxying) if no rule matches.
@available(macOS 15.0, *)
public final class DefaultTrafficDecisionHandler: TrafficDecisionHandler, Sendable {

    // MARK: - Built-in Blocklist

    /// Hardcoded blocklist entries (host substrings) for immediate safety.
    private static let builtInBlocklist: Set<String> = [
        "telemetry",
        "tracking",
        "analytics",
    ]

    // MARK: - TrafficDecisionHandler

    public init() {}

    @MainActor public func evaluate(flow: FlowInfo, config: ProviderConfig) async -> TrafficDecision {
        // 1. Check built-in blocklist
        let hostLower = flow.remoteHost.lowercased()
        for blocked in Self.builtInBlocklist {
            if hostLower.contains(blocked) {
                return .block(reason: "Matched built-in blocklist entry: \(blocked)")
            }
        }

        // 2. If proxying is not enabled in config, pass direct
        guard config.proxyEnabled else {
            return .direct
        }

        // 3. Evaluate user-defined block rules
        if let blockRules = config.blockRules {
            for rule in blockRules {
                if matchesRule(rule: rule, flow: flow) {
                    return .block(reason: "Matched user block rule: \(rule.description)")
                }
            }
        }

        // 4. Evaluate user-defined proxy/allow rules
        if let proxyRules = config.proxyRules {
            for rule in proxyRules {
                if matchesRule(rule: rule, flow: flow) {
                    // Use the rule's custom endpoint if specified, otherwise the flow's own endpoint
                    let endpoint = rule.endpointOverride ?? flow.remoteHost
                    return .allow(endpoint: endpoint)
                }
            }
        }

        // 5. Check if we have a tunnel endpoint — if so, default to proxying
        if let _ = config.tunnelEndpoint {
            return .allow(endpoint: flow.remoteHost)
        }

        // 6. No match, no tunnel → direct
        return .direct
    }

    // MARK: - Rule Matching

    /// Check if a ``TrafficRule`` matches the given flow.
    private func matchesRule(rule: TrafficRule, flow: FlowInfo) -> Bool {
        // Protocol filter
        if let proto = rule.protocolType, proto != flow.protocolType {
            return false
        }

        // Port filter
        if let portRange = rule.portRange {
            if !portRange.contains(flow.remotePort) {
                return false
            }
        }

        // Host matching
        guard let hostPattern = rule.hostPattern else {
            // No host filter → matches everything (with other filters above)
            return true
        }

        let hostLower = flow.remoteHost.lowercased()
        let patternLower = hostPattern.lowercased()

        if patternLower.hasPrefix("*.") {
            // Wildcard subdomain match (e.g., "*.example.com")
            let suffix = String(patternLower.dropFirst(2)) // remove "*."
            return hostLower.hasSuffix(suffix) || hostLower == suffix
        } else if patternLower.hasPrefix("*") {
            // Wildcard prefix match (e.g., "*tracking*")
            let middle = String(patternLower.dropFirst())
            return hostLower.contains(middle)
        } else {
            // Exact match
            return hostLower == patternLower
        }
    }
}
