// RuleStorage.swift — Phantomborder FirewallEngine
// Persistence layer for firewall rules (SQLite via GRDB).

import Foundation

// MARK: - Database Schema

/// GRDB database table definitions for rules and rule sets.
public enum RuleSchema: Sendable {
    public static let rulesTableName = "firewall_rules"
    public static let ruleSetsTableName = "rule_sets"

    public static func createTables(db: any DatabaseWriter) throws {
        try db.write { database in
            // Rules table
            try database.create(table: rulesTableName, ifNotExists: true) { t in
                t.column("id", .text).primaryKey()
                t.column("type_discriminant", .text).notNull()
                t.column("type_payload", .text).notNull()  // JSON-encoded spec
                t.column("action", .text).notNull()
                t.column("priority_raw", .integer).notNull()
                t.column("priority_is_custom", .boolean).notNull()
                t.column("category", .text).notNull()
                t.column("enabled_state", .text).notNull()
                t.column("scheduled_start", .date)
                t.column("scheduled_end", .date)
                t.column("name", .text).notNull()
                t.column("description", .text).notNull()
                t.column("origin", .text).notNull()
                t.column("created_at", .date).notNull()
                t.column("updated_at", .date).notNull()
                t.column("rule_set_id", .text)  // nullable — standalone rules
                t.column("sort_order", .integer).notNull()
            }

            // Rule sets table
            try database.create(table: ruleSetsTableName, ifNotExists: true) { t in
                t.column("id", .text).primaryKey()
                t.column("name", .text).notNull()
                t.column("description", .text).notNull()
                t.column("version", .text).notNull()
                t.column("source_url", .text)
                t.column("last_updated", .date).notNull()
                t.column("category", .text).notNull()
                t.column("is_enabled", .boolean).notNull()
                t.column("is_built_in", .boolean).notNull()
            }
        }
    }
}

// MARK: - Codable Records

/// Database record for a firewall rule.
public struct RuleRecord: Sendable, Codable, Equatable {
    public let id: String
    public let typeDiscriminant: String
    public let typePayload: String  // JSON-encoded spec
    public let action: String
    public let priorityRaw: Int
    public let priorityIsCustom: Bool
    public let category: String
    public let enabledState: String
    public let scheduledStart: Date?
    public let scheduledEnd: Date?
    public let name: String
    public let description: String
    public let origin: String
    public let createdAt: Date
    public let updatedAt: Date
    public let ruleSetId: String?
    public let sortOrder: Int
}

/// Database record for a rule set.
public struct RuleSetRecord: Sendable, Codable, Equatable {
    public let id: String
    public let name: String
    public let description: String
    public let version: String
    public let sourceURL: String?
    public let lastUpdated: Date
    public let category: String
    public let isEnabled: Bool
    public let isBuiltIn: Bool
}

// MARK: - Conversion

extension RuleRecord {
    /// Convert to FirewallRule domain model.
    public func toFirewallRule() -> FirewallRule? {
        guard let uuid = UUID(uuidString: id),
              let ruleAction = RuleAction(rawValue: action),
              let ruleCategory = RuleCategory(rawValue: category),
              let ruleOrigin = RuleOrigin(rawValue: origin),
              let type = parseType() else { return nil }

        let priority: RulePriority = priorityIsCustom ? .custom(priorityRaw) :
            switch priorityRaw {
            case 0: .critical
            case 1: .high
            case 2: .medium
            case 3: .low
            default: .custom(priorityRaw)
            }

        let enabledState: RuleEnabledState
        switch enabledState {
        case "enabled": enabledState = .enabled
        case "disabled": enabledState = .disabled
        default:
            if let start = scheduledStart, let end = scheduledEnd {
                enabledState = .scheduled(DateInterval(start: start, end: end))
            } else {
                enabledState = .enabled
            }
        }

        return FirewallRule(
            id: uuid,
            type: type,
            action: ruleAction,
            priority: priority,
            category: ruleCategory,
            enabledState: enabledState,
            name: name,
            description: description,
            origin: ruleOrigin,
            createdAt: createdAt,
            updatedAt: updatedAt
        )
    }

    private func parseType() -> RuleType? {
        let data = Data(typePayload.utf8)
        switch typeDiscriminant {
        case "domain":
            guard let spec = try? JSONDecoder().decode(DomainRuleSpec.self, from: data) else { return nil }
            return .domain(spec)
        case "ipRange":
            guard let spec = try? JSONDecoder().decode(IPRangeRuleSpec.self, from: data) else { return nil }
            return .ipRange(spec)
        case "protocolRule":
            guard let spec = try? JSONDecoder().decode(ProtocolRuleSpec.self, from: data) else { return nil }
            return .protocolRule(spec)
        case "app":
            guard let spec = try? JSONDecoder().decode(AppRuleSpec.self, from: data) else { return nil }
            return .app(spec)
        default:
            return nil
        }
    }
}

extension FirewallRule {
    /// Convert to database record.
    public func toRecord(ruleSetId: String? = nil, sortOrder: Int = 0) -> RuleRecord {
        let (discriminant, payload): (String, String) = {
            let encoder = JSONEncoder()
            switch type {
            case .domain(let spec):
                guard let data = try? encoder.encode(spec) else { return ("domain", "{}") }
                return ("domain", String(data: data, encoding: .utf8) ?? "{}")
            case .ipRange(let spec):
                guard let data = try? encoder.encode(spec) else { return ("ipRange", "{}") }
                return ("ipRange", String(data: data, encoding: .utf8) ?? "{}")
            case .protocolRule(let spec):
                guard let data = try? encoder.encode(spec) else { return ("protocolRule", "{}") }
                return ("protocolRule", String(data: data, encoding: .utf8) ?? "{}")
            case .app(let spec):
                guard let data = try? encoder.encode(spec) else { return ("app", "{}") }
                return ("app", String(data: data, encoding: .utf8) ?? "{}")
            }
        }()

        let (priorityRaw, priorityIsCustom): (Int, Bool) = {
            switch priority {
            case .critical: return (0, false)
            case .high: return (1, false)
            case .medium: return (2, false)
            case .low: return (3, false)
            case .custom(let v): return (v, true)
            }
        }()

        let enabledStateStr: String
        var scheduledStart: Date?
        var scheduledEnd: Date?
        switch enabledState {
        case .enabled: enabledStateStr = "enabled"
        case .disabled: enabledStateStr = "disabled"
        case .scheduled(let interval):
            enabledStateStr = "scheduled"
            scheduledStart = interval.start
            scheduledEnd = interval.end
        }

        return RuleRecord(
            id: id.uuidString,
            typeDiscriminant: discriminant,
            typePayload: payload,
            action: action.rawValue,
            priorityRaw: priorityRaw,
            priorityIsCustom: priorityIsCustom,
            category: category.rawValue,
            enabledState: enabledStateStr,
            scheduledStart: scheduledStart,
            scheduledEnd: scheduledEnd,
            name: name,
            description: description,
            origin: origin.rawValue,
            createdAt: createdAt,
            updatedAt: updatedAt,
            ruleSetId: ruleSetId,
            sortOrder: sortOrder
        )
    }
}

extension RuleSetRecord {
    public func toRuleSet(rules: [FirewallRule]) -> RuleSet {
        RuleSet(
            id: UUID(uuidString: id) ?? UUID(),
            name: name,
            description: description,
            rules: rules,
            version: version,
            sourceURL: sourceURL.flatMap { URL(string: $0) },
            lastUpdated: lastUpdated,
            category: RuleCategory(rawValue: category) ?? .custom,
            isEnabled: isEnabled,
            isBuiltIn: isBuiltIn
        )
    }
}

extension RuleSet {
    public func toRecord() -> RuleSetRecord {
        RuleSetRecord(
            id: id.uuidString,
            name: name,
            description: description,
            version: version,
            sourceURL: sourceURL?.absoluteString,
            lastUpdated: lastUpdated,
            category: category.rawValue,
            isEnabled: isEnabled,
            isBuiltIn: isBuiltIn
        )
    }
}

// MARK: - Abstract Database Protocol

/// Protocol for rule persistence — allows in-memory or SQLite backends.
public protocol RulePersistence: Sendable {
    func saveRule(_ rule: FirewallRule, ruleSetId: String?) async throws
    func deleteRule(id: UUID) async throws
    func fetchRules(ruleSetId: String?) async throws -> [FirewallRule]
    func saveRuleSet(_ ruleSet: RuleSet) async throws
    func deleteRuleSet(id: UUID) async throws
    func fetchRuleSets() async throws -> [RuleSet]
    func updateRuleSetEnabled(id: UUID, isEnabled: Bool) async throws
}

// MARK: - In-Memory Implementation (fallback / testing)

/// In-memory rule persistence for testing and fallback.
public actor InMemoryRuleStore: RulePersistence {
    private var rules: [UUID: (rule: FirewallRule, ruleSetId: String?)] = [:]
    private var ruleSets: [UUID: RuleSet] = [:]

    public init() {}

    public func saveRule(_ rule: FirewallRule, ruleSetId: String? = nil) throws {
        rules[rule.id] = (rule, ruleSetId)
    }

    public func deleteRule(id: UUID) throws {
        rules.removeValue(forKey: id)
    }

    public func fetchRules(ruleSetId: String? = nil) throws -> [FirewallRule] {
        rules.values
            .filter { ruleSetId == nil || $0.ruleSetId == ruleSetId }
            .map(\.rule)
            .sorted { $0.priority < $1.priority }
    }

    public func saveRuleSet(_ ruleSet: RuleSet) throws {
        ruleSets[ruleSet.id] = ruleSet
    }

    public func deleteRuleSet(id: UUID) throws {
        ruleSets.removeValue(forKey: id)
        // Also remove rules belonging to this set
        for (key, value) in rules where value.ruleSetId == id.uuidString {
            rules.removeValue(forKey: key)
        }
    }

    public func fetchRuleSets() throws -> [RuleSet] {
        Array(ruleSets.values)
    }

    public func updateRuleSetEnabled(id: UUID, isEnabled: Bool) throws {
        ruleSets[id]?.isEnabled = isEnabled
    }
}

// MARK: - Database placeholder

/// Placeholder protocol for GRDB database writer.
/// Replace with actual GRDB.DatabaseWriter when GRDB is integrated.
public protocol DatabaseWriter: Sendable {
    func write(_ block: (any Database) throws -> Void) throws
    func read(_ block: (any Database) throws -> Void) throws
}

/// Placeholder protocol for GRDB database.
public protocol Database: Sendable {
    func create(table: String, ifNotExists: Bool, body: (any TableDefinition) -> Void) throws
}

/// Placeholder protocol for GRDB table definition.
public protocol TableDefinition {
    func column(_ name: String, _ type: ColumnType) -> ColumnDefinition
}

/// Placeholder for GRDB column type.
public enum ColumnType: Sendable {
    case text, integer, boolean, date, blob, double
}

/// Placeholder for GRDB column definition.
public protocol ColumnDefinition {
    func primaryKey() -> Self
    func notNull() -> Self
    func references(_ table: String) -> Self
    func unique() -> Self
    func indexed() -> Self
    func defaults(to: Any?) -> Self
}
