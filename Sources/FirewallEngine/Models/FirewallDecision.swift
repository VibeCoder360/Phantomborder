// FirewallDecision.swift — Phantomborder FirewallEngine
// Output type consumed by T3 proxy decision handler.

import Foundation

/// The action the proxy should take for a connection.
public enum ProxyAction: Sendable, Codable, Equatable {
    case allow
    case block
    case redirect(URL)
}

/// Context describing the connection being evaluated.
public struct DecisionContext: Sendable, Codable, Equatable {
    public let sourceIP: String
    public let destinationIP: String
    public let destinationDomain: String?
    public let destinationPort: UInt16
    public let protocolType: ProtocolType
    public let appBundleId: String?
    public let auditTokenPID: pid_t?
    public let timestamp: Date

    public init(
        sourceIP: String = "0.0.0.0",
        destinationIP: String,
        destinationDomain: String? = nil,
        destinationPort: UInt16,
        protocolType: ProtocolType = .tcp,
        appBundleId: String? = nil,
        auditTokenPID: pid_t? = nil,
        timestamp: Date = .init()
    ) {
        self.sourceIP = sourceIP
        self.destinationIP = destinationIP
        self.destinationDomain = destinationDomain
        self.destinationPort = destinationPort
        self.protocolType = protocolType
        self.appBundleId = appBundleId
        self.auditTokenPID = auditTokenPID
        self.timestamp = timestamp
    }
}

/// The firewall's verdict for a connection attempt.
public struct FirewallDecision: Sendable, Codable, Equatable {
    public let action: ProxyAction
    public let ruleId: UUID?
    public let ruleName: String?
    public let priority: Int
    public let shouldLog: Bool
    public let redirectEndpoint: URL?
    public let matchedAt: Date

    public init(
        action: ProxyAction,
        ruleId: UUID? = nil,
        ruleName: String? = nil,
        priority: Int = Int.max,
        shouldLog: Bool = true,
        redirectEndpoint: URL? = nil,
        matchedAt: Date = .init()
    ) {
        self.action = action
        self.ruleId = ruleId
        self.ruleName = ruleName
        self.priority = priority
        self.shouldLog = shouldLog
        self.redirectEndpoint = redirectEndpoint
        self.matchedAt = matchedAt
    }

    /// Default allow decision when no rules match.
    public static var allow: FirewallDecision {
        FirewallDecision(action: .allow, priority: Int.max, shouldLog: false)
    }

    /// Default block decision for unmatched deny-all policies.
    public static func block(priority: Int = Int.max) -> FirewallDecision {
        FirewallDecision(action: .block, priority: priority, shouldLog: true)
    }
}

/// Transport protocol type.
public enum ProtocolType: String, Sendable, Codable, Equatable, CaseIterable {
    case tcp
    case udp
    case both
}
