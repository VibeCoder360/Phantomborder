// ProtocolMatcher.swift — Phantomborder FirewallEngine
// Protocol and port-based rule matching, including WebRTC detection.

import Foundation

/// Known WebRTC-related ports.
public enum WebRTCDetection {
    /// STUN over UDP (standard).
    public static let stunPort: UInt16 = 3478
    /// STUN over TLS (standard).
    public static let stunsPort: UInt16 = 5349
    /// TURN over TCP/TLS.
    public static let turnPort: UInt16 = 443
    /// Common STUN binding request ports (Google, etc.).
    public static let knownSTUNPorts: Set<UInt16> = [3478, 5349, 19302, 19303, 19304, 19305, 19306, 19307]
    /// DTLS fingerprint on port 443.
    public static let dtlsPort: UInt16 = 443

    /// Check if a connection likely involves WebRTC.
    /// WebRTC uses STUN (3478/5349 UDP) or DTLS (443 TCP).
    public static func isLikelyWebRTC(port: UInt16, protocolType: ProtocolType, domain: String?) -> Bool {
        // STUN/TURN over UDP
        if protocolType == .udp && knownSTUNPorts.contains(port) {
            return true
        }
        // STUN over TCP (less common but possible)
        if protocolType == .tcp && knownSTUNPorts.contains(port) {
            return true
        }
        // Known STUN/TURN server domains
        if let domain = domain?.lowercased() {
            let webrtcDomains = [
                "stun.l.google.com",
                "stun1.l.google.com",
                "stun2.l.google.com",
                "stun3.l.google.com",
                "stun4.l.google.com",
                "stun.services.mozilla.com",
                "stun.ideasip.com",
                "stun.schlund.de",
                "stun.stunprotocol.org",
                "stun.voiparound.com",
                "stun.voipbuster.com",
                "stun.voipstunt.com",
            ]
            for webrtcDomain in webrtcDomains {
                if domain == webrtcDomain || domain.hasSuffix("." + webrtcDomain) {
                    return true
                }
            }
        }
        return false
    }
}

/// Synchronous protocol/port matcher.
public struct ProtocolMatcherSync: Sendable {
    private struct Entry: Sendable {
        let spec: ProtocolRuleSpec
        let ruleId: UUID
        let action: RuleAction
        let priority: Int
    }

    private var entries: [Entry] = []

    public init() {}

    public mutating func add(rule: FirewallRule) {
        guard case .protocolRule(let spec) = rule.type else { return }
        entries.append(Entry(
            spec: spec,
            ruleId: rule.id,
            action: rule.action,
            priority: rule.priority.rawValue
        ))
        entries.sort { $0.priority < $1.priority }
    }

    public mutating func remove(id: UUID) {
        entries.removeAll { $0.ruleId == id }
    }

    /// Evaluate a connection against protocol rules.
    /// Returns matching rule info or nil.
    public func evaluate(
        port: UInt16,
        protocolType: ProtocolType,
        domain: String?
    ) -> (action: RuleAction, priority: Int, ruleId: UUID)? {
        // Already sorted by priority — first match wins
        for entry in entries {
            // Check WebRTC blocking
            if entry.spec.blockWebRTC &&
               WebRTCDetection.isLikelyWebRTC(port: port, protocolType: protocolType, domain: domain) {
                return (action: entry.action, priority: entry.priority, ruleId: entry.ruleId)
            }

            // Check protocol type match
            let protocolMatches: Bool
            switch entry.spec.protocolType {
            case .both:
                protocolMatches = true
            case .tcp:
                protocolMatches = protocolType == .tcp
            case .udp:
                protocolMatches = protocolType == .udp
            }

            guard protocolMatches else { continue }

            // Check port match
            guard entry.spec.ports.matches(port) else { continue }

            return (action: entry.action, priority: entry.priority, ruleId: entry.ruleId)
        }
        return nil
    }
}
