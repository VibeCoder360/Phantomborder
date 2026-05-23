// Rule.swift — Phantomborder FirewallEngine
// Core data model for firewall rules.

import Foundation

/// What to do when a rule matches.
public enum RuleAction: String, Sendable, Codable, Equatable, CaseIterable {
    case allow
    case block
    case allowWithLogging = "allow_with_logging"
    case blockWithLogging = "block_with_logging"

    public var shouldLog: Bool {
        switch self {
        case .allow: return false
        case .block: return true
        case .allowWithLogging: return true
        case .blockWithLogging: return true
        }
    }

    public var effectiveAction: ProxyAction {
        switch self {
        case .allow, .allowWithLogging: return .allow
        case .block, .blockWithLogging: return .block
        }
    }
}

/// Rule priority levels — lower value = higher priority (evaluated first).
public enum RulePriority: Sendable, Codable, Equatable, Comparable {
    case critical   // 0
    case high       // 1
    case medium     // 2
    case low        // 3
    case custom(Int)

    public var rawValue: Int {
        switch self {
        case .critical: return 0
        case .high: return 1
        case .medium: return 2
        case .low: return 3
        case .custom(let v): return v
        }
    }

    public static func < (lhs: RulePriority, rhs: RulePriority) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// Rule category for organization and pre-built sets.
public enum RuleCategory: String, Sendable, Codable, Equatable, CaseIterable {
    case ad
    case tracker
    case malware
    case telemetry
    case privacy
    case custom
    case system
}

/// Who created the rule — affects edit/deletability.
public enum RuleOrigin: String, Sendable, Codable, Equatable {
    case preset
    case user
}

/// When/how a rule is active.
public enum RuleEnabledState: Sendable, Codable, Equatable {
    case enabled
    case disabled
    case scheduled(DateInterval)

    public var isEnabled: Bool {
        if case .disabled = self { return false }
        if case .scheduled(let interval) = self {
            return interval.contains(Date())
        }
        return true
    }
}

// MARK: - Rule Type Specs

/// Domain-based rule specification.
public struct DomainRuleSpec: Sendable, Codable, Equatable, Hashable {
    public let pattern: String      // e.g. "ads.example.com" or "*.tracker.net"
    public let matchType: DomainMatchType

    public init(pattern: String, matchType: DomainMatchType = .domainAndSubdomains) {
        self.pattern = pattern
        self.matchType = matchType
    }
}

/// How a domain pattern should match.
public enum DomainMatchType: String, Sendable, Codable, Equatable, CaseIterable {
    case exact              // "ads.example.com" — only this exact domain
    case domainAndSubdomains // "*.example.com" — match domain and all subdomains
    case tldPlusOne          // "example.com" — match example.com and *.example.com
}

/// IP-based rule specification.
public struct IPRangeRuleSpec: Sendable, Codable, Equatable, Hashable {
    public let cidr: String  // e.g. "192.168.1.0/24" or "2001:db8::/32"

    public init(cidr: String) {
        self.cidr = cidr
    }
}

/// Protocol/port-based rule specification.
public struct ProtocolRuleSpec: Sendable, Codable, Equatable, Hashable {
    public let protocolType: ProtocolType
    public let ports: PortSpec
    public let blockWebRTC: Bool

    public init(protocolType: ProtocolType = .both, ports: PortSpec = .all, blockWebRTC: Bool = false) {
        self.protocolType = protocolType
        self.ports = ports
        self.blockWebRTC = blockWebRTC
    }
}

/// Port specification for protocol rules.
public enum PortSpec: Sendable, Codable, Equatable, Hashable {
    case all
    case specific(UInt16)
    case range(UInt16, UInt16)  // startPort, endPort
    case list([UInt16])

    public func matches(_ port: UInt16) -> Bool {
        switch self {
        case .all: return true
        case .specific(let p): return port == p
        case .range(let start, let end): return port >= start && port <= end
        case .list(let ports): return ports.contains(port)
        }
    }
}

/// Per-app rule specification.
public struct AppRuleSpec: Sendable, Codable, Equatable, Hashable {
    public let bundleIdentifier: String?
    public let processName: String?
    public let auditTokenPID: pid_t?

    public init(bundleIdentifier: String? = nil, processName: String? = nil, auditTokenPID: pid_t? = nil) {
        self.bundleIdentifier = bundleIdentifier
        self.processName = processName
        self.auditTokenPID = auditTokenPID
    }
}

/// Discriminated union for rule type payloads.
public enum RuleType: Sendable, Codable, Equatable {
    case domain(DomainRuleSpec)
    case ipRange(IPRangeRuleSpec)
    case protocolRule(ProtocolRuleSpec)
    case app(AppRuleSpec)

    // MARK: Codable (manual for enum with associated values)
    private enum CodingKeys: String, CodingKey {
        case domain, ipRange, protocolRule, app
    }

    private enum Discriminant: String, Codable {
        case domain, ipRange, protocolRule, app
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .domain(let spec):
            try container.encode(Discriminant.domain, forKey: .domain)
            try spec.encode(to: encoder)
        case .ipRange(let spec):
            try container.encode(Discriminant.ipRange, forKey: .ipRange)
            try spec.encode(to: encoder)
        case .protocolRule(let spec):
            try container.encode(Discriminant.protocolRule, forKey: .protocolRule)
            try spec.encode(to: encoder)
        case .app(let spec):
            try container.encode(Discriminant.app, forKey: .app)
            try spec.encode(to: encoder)
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let _ = try? container.decode(Discriminant.self, forKey: .domain) {
            self = try .domain(DomainRuleSpec(from: decoder))
        } else if let _ = try? container.decode(Discriminant.self, forKey: .ipRange) {
            self = try .ipRange(IPRangeRuleSpec(from: decoder))
        } else if let _ = try? container.decode(Discriminant.self, forKey: .protocolRule) {
            self = try .protocolRule(ProtocolRuleSpec(from: decoder))
        } else if let _ = try? container.decode(Discriminant.self, forKey: .app) {
            self = try .app(AppRuleSpec(from: decoder))
        } else {
            let context = DecodingError.Context(
                codingPath: decoder.codingPath,
                debugDescription: "Unknown RuleType discriminant"
            )
            throw DecodingError.dataCorrupted(context)
        }
    }

    /// User-friendly display name.
    public var displayName: String {
        switch self {
        case .domain: return "Domain"
        case .ipRange: return "IP Range"
        case .protocolRule: return "Protocol"
        case .app: return "Application"
        }
    }
}

// MARK: - Firewall Rule

/// A single firewall rule.
public struct FirewallRule: Identifiable, Sendable, Codable, Equatable {
    public let id: UUID
    public var type: RuleType
    public var action: RuleAction
    public var priority: RulePriority
    public var category: RuleCategory
    public var enabledState: RuleEnabledState
    public var name: String
    public var description: String
    public var origin: RuleOrigin
    public let createdAt: Date
    public var updatedAt: Date

    public init(
        id: UUID = UUID(),
        type: RuleType,
        action: RuleAction,
        priority: RulePriority = .medium,
        category: RuleCategory = .custom,
        enabledState: RuleEnabledState = .enabled,
        name: String,
        description: String = "",
        origin: RuleOrigin = .user,
        createdAt: Date = .init(),
        updatedAt: Date = .init()
    ) {
        self.id = id
        self.type = type
        self.action = action
        self.priority = priority
        self.category = category
        self.enabledState = enabledState
        self.name = name
        self.description = description
        self.origin = origin
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    public var isEnabled: Bool {
        enabledState.isEnabled
    }

    /// Specificity ranking — more specific rules win ties.
    /// Domain > App > IP > Protocol
    public var specificity: Int {
        switch type {
        case .domain: return 3
        case .app: return 2
        case .ipRange: return 1
        case .protocolRule: return 0
        }
    }
}
