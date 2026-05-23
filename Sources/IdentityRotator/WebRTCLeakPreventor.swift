// WebRTCLeakPreventor.swift — Blocks WebRTC STUN/TURN direct connections to prevent IP leaks
// Generates firewall rules that block WebRTC ICE candidate gathering

import Foundation
import CoreProxy

/// Errors for WebRTC leak prevention
public enum WebRTCLeakError: Error, Sendable, LocalizedError {
    case ruleGenerationFailed
    case icedetectionFailed

    public var errorDescription: String? {
        switch self {
        case .ruleGenerationFailed:
            return "Failed to generate WebRTC block rules"
        case .icedetectionFailed:
            return "Failed to detect ICE candidates"
        }
    }
}

/// Known WebRTC STUN/TURN servers and ports
public enum WebRTCKnownServers {
    /// Google STUN servers
    public static let googleSTUN: [String] = [
        "stun.l.google.com",
        "stun1.l.google.com",
        "stun2.l.google.com",
        "stun3.l.google.com",
        "stun4.l.google.com",
    ]

    /// Common STUN/TURN ports
    public static let stunPorts: Set<UInt16> = [3478, 3479]
    public static let stunTLSPorts: Set<UInt16> = [5349, 5350]
    public static let turnPorts: Set<UInt16> = [3478, 3479, 5349, 5350, 443]

    /// Domains commonly used for WebRTC signaling that should be monitored
    public static let signalingDomains: Set<String> = [
        "meet.jit.si",
        "webrtc.org",
        "janus.conf.meetecho.com",
        "sfu.webrtc.org",
    ]
}

/// Actor that manages WebRTC leak prevention
public actor WebRTCLeakPreventor: Sendable {
    // MARK: - State

    /// Whether WebRTC blocking is enabled
    public private(set) var isEnabled: Bool

    /// Additional user-configured block rules
    private var customRules: [WebRTCBlockRule]

    /// Whether to block ALL STUN/TURN traffic (aggressive mode)
    private var aggressiveBlocking: Bool

    /// Whether to block UDP on STUN/TURN ports
    private var blockUDP: Bool

    /// Whether to block TCP on STUN/TURN ports
    private var blockTCP: Bool

    /// Domains that are currently being blocked
    private var blockedDomains: Set<String>

    /// Ports that are currently being blocked
    private var blockedPorts: Set<UInt16>

    /// Statistics
    private var blockedConnectionCount: Int = 0

    // MARK: - Init

    public init(
        isEnabled: Bool = true,
        aggressiveBlocking: Bool = true,
        blockUDP: Bool = true,
        blockTCP: Bool = true,
        customRules: [WebRTCBlockRule] = []
    ) {
        self.isEnabled = isEnabled
        self.aggressiveBlocking = aggressiveBlocking
        self.blockUDP = blockUDP
        self.blockTCP = blockTCP
        self.customRules = customRules
        self.blockedDomains = []
        self.blockedPorts = []

        if isEnabled {
            applyBlocking()
        }
    }

    // MARK: - Configuration

    /// Enable or disable WebRTC blocking
    public func setEnabled(_ enabled: Bool) {
        isEnabled = enabled
        if enabled {
            applyBlocking()
        } else {
            clearBlocking()
        }
    }

    /// Set aggressive mode (blocks all STUN/TURN ports regardless of domain)
    public func setAggressiveBlocking(_ aggressive: Bool) {
        aggressiveBlocking = aggressive
        if isEnabled {
            applyBlocking()
        }
    }

    /// Add custom block rules
    public func addCustomRules(_ rules: [WebRTCBlockRule]) {
        customRules.append(contentsOf: rules)
        if isEnabled {
            applyBlocking()
        }
    }

    /// Remove a custom rule
    public func removeCustomRule(domain: String, port: UInt16?) {
        customRules.removeAll { $0.domain == domain && $0.port == port }
        if isEnabled {
            applyBlocking()
        }
    }

    // MARK: - Rule Generation

    /// Generate firewall rules that should be injected into the FirewallEngine
    /// Returns rules in a format the FirewallEngine can consume
    public func generateFirewallRules() -> [FirewallRuleRepresentation] {
        guard isEnabled else { return [] }

        var rules: [FirewallRuleRepresentation] = []

        // 1. Block specific STUN/TURN domains
        for domain in WebRTCKnownServers.googleSTUN {
            rules.append(FirewallRuleRepresentation(
                description: "Block STUN: \(domain)",
                action: .deny,
                protocol: .any,
                remoteHost: domain,
                remotePort: nil,
                priority: 100
            ))
        }

        // 2. Block STUN/TURN ports (aggressive mode)
        if aggressiveBlocking {
            for port in WebRTCKnownServers.stunPorts {
                if blockUDP {
                    rules.append(FirewallRuleRepresentation(
                        description: "Block STUN UDP port \(port)",
                        action: .deny,
                        protocol: .udp,
                        remoteHost: nil,
                        remotePort: "\(port)",
                        priority: 110
                    ))
                }
                if blockTCP {
                    rules.append(FirewallRuleRepresentation(
                        description: "Block STUN TCP port \(port)",
                        action: .deny,
                        protocol: .tcp,
                        remoteHost: nil,
                        remotePort: "\(port)",
                        priority: 110
                    ))
                }
            }

            // Block TURN TLS ports
            for port in WebRTCKnownServers.stunTLSPorts {
                if blockTCP {
                    rules.append(FirewallRuleRepresentation(
                        description: "Block TURN TLS port \(port)",
                        action: .deny,
                        protocol: .tcp,
                        remoteHost: nil,
                        remotePort: "\(port)",
                        priority: 110
                    ))
                }
            }
        }

        // 3. Custom rules
        for rule in customRules {
            rules.append(FirewallRuleRepresentation(
                description: "Block WebRTC custom: \(rule.domain):\(rule.port.map(String.init) ?? "*")",
                action: .deny,
                protocol: .any,
                remoteHost: rule.domain == "*" ? nil : rule.domain,
                remotePort: rule.port.map { "\($0)" },
                priority: 105
            ))
        }

        // 4. Default rules from module constants
        for defaultRule in defaultWebRTCBlockRules {
            guard defaultRule.domain != "*" else { continue } // Port-only rules handled above
            rules.append(FirewallRuleRepresentation(
                description: "Block WebRTC: \(defaultRule.domain)",
                action: .deny,
                protocol: .any,
                remoteHost: defaultRule.domain,
                remotePort: defaultRule.port.map { "\($0)" },
                priority: 100
            ))
        }

        return rules
    }

    // MARK: - Flow Inspection

    /// Check if a connection should be blocked as a potential WebRTC leak
    /// Call this from the NETransparentProxyProvider's flow handler
    public func shouldBlockConnection(
        remoteHost: String,
        remotePort: UInt16,
        protocol: TransportProtocolType = .tcp
    ) -> Bool {
        guard isEnabled else { return false }

        // Check known STUN/TURN domains
        if WebRTCKnownServers.googleSTUN.contains(remoteHost) {
            blockedConnectionCount += 1
            return true
        }

        // Check all default STUN domains
        for rule in defaultWebRTCBlockRules {
            if rule.domain == "*" {
                // Port-only rule
                if let port = rule.port, port == remotePort {
                    if (protocol == .udp && blockUDP) || (protocol == .tcp && blockTCP) {
                        blockedConnectionCount += 1
                        return true
                    }
                }
            } else if remoteHost.hasSuffix(rule.domain) || remoteHost == rule.domain {
                if let port = rule.port {
                    if port == remotePort {
                        blockedConnectionCount += 1
                        return true
                    }
                } else {
                    blockedConnectionCount += 1
                    return true
                }
            }
        }

        // Check custom rules
        for rule in customRules {
            if rule.domain == "*" {
                if let port = rule.port, port == remotePort {
                    blockedConnectionCount += 1
                    return true
                }
            } else if remoteHost.hasSuffix(rule.domain) || remoteHost == rule.domain {
                if let port = rule.port {
                    if port == remotePort {
                        blockedConnectionCount += 1
                        return true
                    }
                } else {
                    blockedConnectionCount += 1
                    return true
                }
            }
        }

        // Aggressive mode: block known STUN/TURN ports to any host
        if aggressiveBlocking {
            if WebRTCKnownServers.turnPorts.contains(remotePort) {
                blockedConnectionCount += 1
                return true
            }
        }

        return false
    }

    /// Get the number of blocked connections
    public func getBlockedCount() -> Int {
        return blockedConnectionCount
    }

    /// Reset statistics
    public func resetStats() {
        blockedConnectionCount = 0
    }

    // MARK: - Internal

    private func applyBlocking() {
        blockedDomains = Set(WebRTCKnownServers.googleSTUN)
        blockedPorts = WebRTCKnownServers.turnPorts

        // Add custom rule domains and ports
        for rule in customRules {
            if rule.domain != "*" {
                blockedDomains.insert(rule.domain)
            }
            if let port = rule.port {
                blockedPorts.insert(port)
            }
        }
    }

    private func clearBlocking() {
        blockedDomains = []
        blockedPorts = []
    }
}

// MARK: - Helper Types

/// Simplified firewall rule representation for WebRTC blocking
public struct FirewallRuleRepresentation: Sendable, Identifiable {
    public let id: UUID = UUID()
    public let description: String
    public let action: RuleAction
    public let protocol: TransportProtocolType
    public let remoteHost: String?
    public let remotePort: String?
    public let priority: Int
}

public enum RuleAction: String, Sendable {
    case allow
    case deny
    case proxy
    case rewrite
}

public enum TransportProtocolType: String, Sendable {
    case tcp
    case udp
    case any
}
