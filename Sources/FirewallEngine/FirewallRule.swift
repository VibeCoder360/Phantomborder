import Foundation
import CoreProxy
import Network

// MARK: - Rule Action

/// Determines what action to take when a firewall rule matches.
public enum RuleAction: String, Sendable, Codable, CaseIterable {
    case allow
    case block
    case tunnel
    case direct
}

// MARK: - Rule Protocol

/// Transport protocol filter for firewall rules.
/// Extends the transport protocols from FlowProtocol with `.any` for
/// protocol-agnostic matching.
public enum RuleProtocol: String, Sendable, Codable, CaseIterable {
    case tcp
    case udp
    case any

    /// Check if this rule protocol matches a concrete flow protocol.
    func matches(_ flowProtocol: FlowProtocol) -> Bool {
        switch self {
        case .any:
            return true
        case .tcp:
            return flowProtocol == .tcp
        case .udp:
            return flowProtocol == .udp
        }
    }
}

// MARK: - Firewall Rule

/// A single firewall rule with match criteria and an action.
public struct FirewallRule: Identifiable, Sendable, Codable, Equatable {
    public let id: UUID
    public var name: String
    public var protocolType: RuleProtocol
    public var remoteHost: String?
    public var remotePort: UInt16?
    public var localPort: UInt16?
    public var action: RuleAction
    public var enabled: Bool
    public var priority: Int
    public var createdAt: Date

    // MARK: - Initialization

    public init(
        id: UUID = UUID(),
        name: String,
        action: RuleAction = .direct,
        protocolType: RuleProtocol = .any,
        remoteHost: String? = nil,
        remotePort: UInt16? = nil,
        localPort: UInt16? = nil,
        enabled: Bool = true,
        priority: Int = 100,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.action = action
        self.protocolType = protocolType
        self.remoteHost = remoteHost
        self.remotePort = remotePort
        self.localPort = localPort
        self.enabled = enabled
        self.priority = priority
        self.createdAt = createdAt
    }

    // MARK: - Coding

    public enum CodingKeys: String, CodingKey {
        case id, name, action, protocolType, remoteHost, remotePort, localPort
        case enabled, priority, createdAt
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        action = try container.decode(RuleAction.self, forKey: .action)
        protocolType = try container.decode(RuleProtocol.self, forKey: .protocolType)
        remoteHost = try container.decodeIfPresent(String.self, forKey: .remoteHost)
        remotePort = try container.decodeIfPresent(UInt16.self, forKey: .remotePort)
        localPort = try container.decodeIfPresent(UInt16.self, forKey: .localPort)
        enabled = try container.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        priority = try container.decodeIfPresent(Int.self, forKey: .priority) ?? 100
        createdAt = try container.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
    }
}
