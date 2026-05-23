import Foundation
import CoreProxy
import Network

@available(macOS 15.0, *)
@MainActor
public final class RuleEngine: Sendable {
    private var rules: [FirewallRule] = []
    private let lock = NSLock()

    // MARK: - Rule Management

    public func addRule(_ rule: FirewallRule) {
        lock.withLock { rules.append(rule) }
        rules.sort { $0.priority < $1.priority }
    }

    public func removeRule(id: UUID) {
        lock.withLock {
            rules.removeAll { $0.id == id }
        }
    }

    public func updateRule(_ rule: FirewallRule) {
        lock.withLock {
            if let index = rules.firstIndex(where: { $0.id == rule.id }) {
                rules[index] = rule
            }
        }
        rules.sort { $0.priority < $1.priority }
    }

    public func setRules(_ newRules: [FirewallRule]) {
        lock.withLock { rules = newRules }
        rules.sort { $0.priority < $1.priority }
    }

    public func getRules() -> [FirewallRule] {
        lock.withLock { rules }
    }

    // MARK: - Flow Evaluation

    /// Evaluate a flow against the current ruleset, returning the first matching rule's decision.
    /// Falls back to `.direct` if no rule matches.
    public func evaluate(flow: FlowInfo) -> TrafficDecision {
        let snapshot = lock.withLock { rules }

        for rule in snapshot {
            guard rule.enabled else { continue }
            if matches(rule: rule, flow: flow) {
                return mapAction(rule.action, host: flow.remoteHost)
            }
        }

        // Default: let through directly if no rule matches
        return .direct
    }

    // MARK: - Action → TrafficDecision Mapping

    private func mapAction(_ action: RuleAction, host: String) -> TrafficDecision {
        switch action {
        case .allow:
            return .allow(endpoint: host)
        case .block:
            return .block(reason: "Blocked by firewall rule")
        case .tunnel:
            return .allow(endpoint: host) // tunneled traffic routes through the relay
        case .direct:
            return .direct
        }
    }

    // MARK: - Pattern Matching

    private func matches(rule: FirewallRule, flow: FlowInfo) -> Bool {
        // Protocol check
        if !rule.protocolType.matches(flow.protocolType) {
            return false
        }

        // Remote port check
        if let remotePort = rule.remotePort, flow.remotePort != remotePort {
            return false
        }

        // Local port check
        if let localPort = rule.localPort, flow.localPort != localPort {
            return false
        }

        // Remote host check
        if let remoteHost = rule.remoteHost, !remoteHost.isEmpty {
            if !hostMatches(pattern: remoteHost, host: flow.remoteHost) {
                return false
            }
        }

        return true
    }

    /// Match a host pattern against an actual host.
    /// Supports:
    ///   - Exact match: "example.com"
    ///   - Wildcard prefix: "*.example.com"
    ///   - CIDR notation: "10.0.0.0/8"
    ///   - Any: "*"
    private func hostMatches(pattern: String, host: String) -> Bool {
        // Wildcard: matches everything
        if pattern == "*" {
            return true
        }

        // Wildcard domain matching: *.example.com
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(2)) // drop "*."
            return host == suffix || host.hasSuffix("." + suffix)
        }

        // CIDR range matching (IPv4 only)
        if pattern.contains("/") {
            return cidrMatches(cidr: pattern, host: host)
        }

        // Exact match
        return host == pattern
    }

    /// Check if an IP address falls within a CIDR range.
    private func cidrMatches(cidr: String, host: String) -> Bool {
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2,
              let prefixLength = Int(parts.last),
              let networkAddr = IPv4Address(String(parts.first!)),
              let hostAddr = IPv4Address(host)
        else {
            return false
        }

        let networkRaw = withUnsafeBytes(of: networkAddr.rawValue) { $0.load(as: UInt32.self) }
        let hostRaw = withUnsafeBytes(of: hostAddr.rawValue) { $0.load(as: UInt32.self) }

        guard prefixLength >= 0, prefixLength <= 32 else { return false }

        let mask: UInt32 = prefixLength == 0 ? 0 : (~0) << (32 - prefixLength)
        return (networkRaw & mask) == (hostRaw & mask)
    }
}
