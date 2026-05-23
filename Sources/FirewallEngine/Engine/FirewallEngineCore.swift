// FirewallEngineCore.swift — Phantomborder FirewallEngine
// Main firewall rules evaluation engine with priority-based conflict resolution.

import Foundation

/// The core firewall rules engine. Thread-safe via actor isolation.
/// Evaluates connections against all registered rules and returns decisions.
public actor FirewallEngineCore: Sendable {

    // MARK: - State

    private var allRules: [FirewallRule] = []
    private var ruleSets: [UUID: RuleSet] = [:]
    private var domainMatcher = DomainMatcherSync()
    private var ipMatcher = IPMatcherSync()
    private var protocolMatcher = ProtocolMatcherSync()
    private var appMatcher = AppMatcherSync()
    private var persistence: (any RulePersistence)?

    /// Default policy when no rules match.
    public var defaultPolicy: ProxyAction = .allow

    /// Whether the engine is currently active.
    public var isActive: Bool = false

    /// Statistics for monitoring.
    public struct Stats: Sendable {
        public var totalRules: Int = 0
        public var enabledRules: Int = 0
        public var ruleSetsActive: Int = 0
        public var totalEvaluations: Int = 0
        public var totalBlocked: Int = 0
        public var totalAllowed: Int = 0
    }

    public private(set) var stats = Stats()

    // MARK: - Initialization

    public init(persistence: (any RulePersistence)? = nil) {
        self.persistence = persistence
    }

    /// Initialize with a persistence backend and load all rules.
    public init(persistence: any RulePersistence) async throws {
        self.persistence = persistence
        try await reloadFromStorage()
    }

    // MARK: - Rule Management

    /// Add a single rule and rebuild matchers.
    public func addRule(_ rule: FirewallRule) {
        allRules.append(rule)
        indexRule(rule)
        updateStats()
    }

    /// Remove a rule by ID and rebuild matchers.
    public func removeRule(id: UUID) {
        allRules.removeAll { $0.id == id }
        rebuildMatchers()
        updateStats()
    }

    /// Update an existing rule.
    public func updateRule(_ rule: FirewallRule) {
        if let idx = allRules.firstIndex(where: { $0.id == rule.id }) {
            allRules[idx] = rule
            rebuildMatchers()
            updateStats()
        }
    }

    /// Enable or disable a specific rule.
    public func setRuleEnabled(id: UUID, enabled: Bool) {
        if let idx = allRules.firstIndex(where: { $0.id == id }) {
            allRules[idx].enabledState = enabled ? .enabled : .disabled
            allRules[idx].updatedAt = .init()
            rebuildMatchers()
            updateStats()
        }
    }

    /// Add a complete rule set.
    public func addRuleSet(_ ruleSet: RuleSet) async throws {
        ruleSets[ruleSet.id] = ruleSet
        for rule in ruleSet.rules {
            allRules.append(rule)
        }
        rebuildMatchers()
        updateStats()

        if let persistence {
            try await persistence.saveRuleSet(ruleSet)
            for (i, rule) in ruleSet.rules.enumerated() {
                try await persistence.saveRule(rule, ruleSetId: ruleSet.id.uuidString)
            }
        }
    }

    /// Enable a rule set and index all its rules.
    public func enableRuleSet(id: UUID) async throws {
        ruleSets[id]?.isEnabled = true
        if let ruleSet = ruleSets[id] {
            for rule in ruleSet.rules {
                if !allRules.contains(where: { $0.id == rule.id }) {
                    allRules.append(rule)
                }
            }
            rebuildMatchers()
            updateStats()
        }
        if let persistence {
            try await persistence.updateRuleSetEnabled(id: id, isEnabled: true)
        }
    }

    /// Disable a rule set and remove its rules from active evaluation.
    public func disableRuleSet(id: UUID) async throws {
        ruleSets[id]?.isEnabled = false
        if let ruleSet = ruleSets[id] {
            let ruleIds = Set(ruleSet.rules.map(\.id))
            allRules.removeAll { ruleIds.contains($0.id) }
            rebuildMatchers()
            updateStats()
        }
        if let persistence {
            try await persistence.updateRuleSetEnabled(id: id, isEnabled: false)
        }
    }

    /// Remove a rule set and all its rules.
    public func removeRuleSet(id: UUID) async throws {
        if let ruleSet = ruleSets.removeValue(forKey: id) {
            let ruleIds = Set(ruleSet.rules.map(\.id))
            allRules.removeAll { ruleIds.contains($0.id) }
            rebuildMatchers()
            updateStats()
        }
        if let persistence {
            try await persistence.deleteRuleSet(id: id)
        }
    }

    /// Load all preset rule sets.
    public func loadPresets() {
        for preset in RulePresets.allPresets {
            ruleSets[preset.id] = preset
            if preset.isEnabled {
                for rule in preset.rules {
                    allRules.append(rule)
                }
            }
        }
        rebuildMatchers()
        updateStats()
    }

    /// Import rules from an EasyList-compatible filter string.
    public func importFilterList(
        content: String,
        name: String,
        category: RuleCategory = .ad
    ) async throws -> Int {
        let rules = EasyListParser.parse(content: content, category: category)
        let ruleSet = RuleSet(
            name: name,
            description: "Imported from EasyList filter",
            rules: rules,
            category: category,
            isEnabled: true,
            isBuiltIn: false
        )

        try await addRuleSet(ruleSet)
        return rules.count
    }

    /// Reload all rules from persistence.
    public func reloadFromStorage() async throws {
        guard let persistence else { return }
        allRules.removeAll()
        ruleSets.removeAll()

        let sets = try await persistence.fetchRuleSets()
        for set in sets {
            ruleSets[set.id] = set
            if set.isEnabled {
                let rules = try await persistence.fetchRules(ruleSetId: set.id.uuidString)
                allRules.append(contentsOf: rules)
            }
        }

        // Load standalone rules (no rule set)
        let standaloneRules = try await persistence.fetchRules(ruleSetId: nil)
        allRules.append(contentsOf: standaloneRules)

        rebuildMatchers()
        updateStats()
    }

    /// Rebuild all matchers from current rule list.
    public func reloadAllRules() {
        rebuildMatchers()
        updateStats()
    }

    // MARK: - Evaluation (Core)

    /// Evaluate a connection context against all active rules.
    /// This is the main entry point called by T3 proxy decision handler.
    ///
    /// Resolution order:
    /// 1. Filter to enabled rules only
    /// 2. Sort by priority (lower value = higher priority = evaluated first)
    /// 3. Evaluate each rule in priority order
    /// 4. First match wins
    /// 5. On same priority, most specific type wins (domain > app > IP > protocol)
    /// 6. On same priority and type, block wins over allow
    public func evaluate(_ context: DecisionContext) -> FirewallDecision {
        stats.totalEvaluations += 1

        let enabledRules = allRules.filter(\.isEnabled)

        // Collect all matching rules
        var matches: [(rule: FirewallRule, match: MatchResult)] = []

        for rule in enabledRules {
            if let match = matchRule(rule, context: context) {
                matches.append((rule, match))
            }
        }

        guard !matches.isEmpty else {
            stats.totalAllowed += 1
            return .allow
        }

        // Sort: priority ascending, then specificity descending, then block preference
        let best = matches.sorted { a, b in
            if a.rule.priority != b.rule.priority {
                return a.rule.priority < b.rule.priority
            }
            if a.rule.specificity != b.rule.specificity {
                return a.rule.specificity > b.rule.specificity
            }
            // Same priority + specificity: block wins over allow
            let aBlocks = a.rule.action.effectiveAction == .block
            let bBlocks = b.rule.action.effectiveAction == .block
            if aBlocks != bBlocks { return aBlocks }
            return false
        }.first!

        let decision = FirewallDecision(
            action: best.rule.action.effectiveAction,
            ruleId: best.rule.id,
            ruleName: best.rule.name,
            priority: best.rule.priority.rawValue,
            shouldLog: best.rule.action.shouldLog,
            matchedAt: .init()
        )

        if decision.action == .block {
            stats.totalBlocked += 1
        } else {
            stats.totalAllowed += 1
        }

        return decision
    }

    /// Quick check if a domain is blocked (no full context needed).
    public func isDomainBlocked(_ domain: String) -> Bool {
        let result = domainMatcher.evaluate(domain: domain)
        if let match = result, match.action.effectiveAction == .block {
            return true
        }
        return false
    }

    /// Quick check if an IP is blocked.
    public func isIPBlocked(_ ip: String) -> Bool {
        let result = ipMatcher.evaluate(ip: ip)
        if let match = result, match.action.effectiveAction == .block {
            return true
        }
        return false
    }

    // MARK: - Query

    /// Get all active rules.
    public func getRules() -> [FirewallRule] {
        allRules.sorted { $0.priority < $1.priority }
    }

    /// Get all rule sets.
    public func getRuleSets() -> [RuleSet] {
        Array(ruleSets.values)
    }

    /// Get a specific rule by ID.
    public func getRule(id: UUID) -> FirewallRule? {
        allRules.first { $0.id == id }
    }

    // MARK: - Private

    private enum MatchResult {
        case matched
    }

    private func matchRule(_ rule: FirewallRule, context: DecisionContext) -> MatchResult? {
        switch rule.type {
        case .domain(let spec):
            let domain = (context.destinationDomain ?? context.destinationIP).lowercased()
            guard domainMatches(spec: spec, input: domain) else { return nil }
            return .matched

        case .ipRange(let spec):
            guard CIDRRange(spec.cidr)?.contains(ip: context.destinationIP) == true else { return nil }
            return .matched

        case .protocolRule(let spec):
            let protocolMatches: Bool
            switch spec.protocolType {
            case .both: protocolMatches = true
            case .tcp: protocolMatches = context.protocolType == .tcp
            case .udp: protocolMatches = context.protocolType == .udp
            }
            guard protocolMatches && spec.ports.matches(context.destinationPort) else { return nil }

            // Check WebRTC
            if spec.blockWebRTC,
               WebRTCDetection.isLikelyWebRTC(
                   port: context.destinationPort,
                   protocolType: context.protocolType,
                   domain: context.destinationDomain
               ) {
                return .matched
            }

            return .matched

        case .app(let spec):
            var matches = false

            // Match by bundle ID
            if let entryBundleId = spec.bundleIdentifier, let connBundleId = context.appBundleId {
                matches = entryBundleId == connBundleId ||
                          connBundleId.hasSuffix("." + entryBundleId)
            }

            // Match by audit token PID
            if !matches, let entryPID = spec.auditTokenPID, let connPID = context.auditTokenPID {
                matches = entryPID == connPID
            }

            // Match by process name (basic)
            if !matches, let entryName = spec.processName, let connBundleId = context.appBundleId {
                matches = connBundleId.localizedCaseInsensitiveContains(entryName)
            }

            return matches ? .matched : nil
        }
    }

    private func domainMatches(spec: DomainRuleSpec, input: String) -> Bool {
        let pattern = spec.pattern.lowercased()
        switch spec.matchType {
        case .exact:
            return input == pattern
        case .domainAndSubdomains:
            return input == pattern || input.hasSuffix("." + pattern)
        case .tldPlusOne:
            return input == pattern || input.hasSuffix("." + pattern)
        }
    }

    private func indexRule(_ rule: FirewallRule) {
        switch rule.type {
        case .domain: domainMatcher.add(rule: rule)
        case .ipRange: ipMatcher.add(rule: rule)
        case .protocolRule: protocolMatcher.add(rule: rule)
        case .app: appMatcher.add(rule: rule)
        }
    }

    private func rebuildMatchers() {
        let enabledRules = allRules.filter(\.isEnabled).sorted { $0.priority < $1.priority }

        domainMatcher = DomainMatcherSync()
        ipMatcher = IPMatcherSync()
        protocolMatcher = ProtocolMatcherSync()
        appMatcher = AppMatcherSync()

        for rule in enabledRules {
            indexRule(rule)
        }
    }

    private func updateStats() {
        stats.totalRules = allRules.count
        stats.enabledRules = allRules.filter(\.isEnabled).count
        stats.ruleSetsActive = ruleSets.values.filter(\.isEnabled).count
    }
}

// MARK: - Convenience: Shared Engine

/// Shared firewall engine instance for app-wide use.
public enum FirewallEngine {
    private static var _shared: FirewallEngineCore?

    /// Configure the shared engine with persistence.
    public static func configure(persistence: (any RulePersistence)? = nil) async throws -> FirewallEngineCore {
        if let existing = _shared { return existing }
        let engine: FirewallEngineCore
        if let persistence {
            engine = try await FirewallEngineCore(persistence: persistence)
        } else {
            engine = FirewallEngineCore()
        }
        _shared = engine
        return engine
    }

    /// Get the shared engine. Must call configure() first.
    public static var shared: FirewallEngineCore {
        guard let engine = _shared else {
            fatalError("FirewallEngine.shared accessed before configure(). Call FirewallEngine.configure() first.")
        }
        return engine
    }
}
