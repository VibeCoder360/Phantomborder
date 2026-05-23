// RuleSet.swift — Phantomborder FirewallEngine
// A named collection of firewall rules.

import Foundation

/// A named collection of related firewall rules.
public struct RuleSet: Identifiable, Sendable, Codable, Equatable {
    public let id: UUID
    public var name: String
    public var description: String
    public var rules: [FirewallRule]
    public var version: String
    public var sourceURL: URL?
    public var lastUpdated: Date
    public var category: RuleCategory
    public var isEnabled: Bool
    public var isBuiltIn: Bool

    public init(
        id: UUID = UUID(),
        name: String,
        description: String = "",
        rules: [FirewallRule] = [],
        version: String = "1.0.0",
        sourceURL: URL? = nil,
        lastUpdated: Date = .init(),
        category: RuleCategory = .custom,
        isEnabled: Bool = true,
        isBuiltIn: Bool = false
    ) {
        self.id = id
        self.name = name
        self.description = description
        self.rules = rules
        self.version = version
        self.sourceURL = sourceURL
        self.lastUpdated = lastUpdated
        self.category = category
        self.isEnabled = isEnabled
        self.isBuiltIn = isBuiltIn
    }

    /// Total rule count.
    public var ruleCount: Int {
        rules.count
    }

    /// Count of enabled rules.
    public var enabledRuleCount: Int {
        rules.filter(\.isEnabled).count
    }

    /// Add a rule, returning a new RuleSet.
    public mutating func addRule(_ rule: FirewallRule) {
        rules.append(rule)
        lastUpdated = .init()
    }

    /// Remove a rule by ID, returning a new RuleSet.
    public mutating func removeRule(id: UUID) {
        rules.removeAll { $0.id == id }
        lastUpdated = .init()
    }

    /// Find a rule by ID.
    public func rule(id: UUID) -> FirewallRule? {
        rules.first { $0.id == id }
    }
}
