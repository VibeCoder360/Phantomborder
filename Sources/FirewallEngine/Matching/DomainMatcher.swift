// DomainMatcher.swift — Phantomborder FirewallEngine
// Efficient domain matching using a trie structure.

import Foundation

/// Non-actor-based domain matcher for use in synchronous evaluation paths.
/// Thread-safe when accessed from a single actor (e.g., FirewallEngineCore).
public struct DomainMatcherSync: Sendable {
    private struct TrieNode: Sendable {
        var children: [String: TrieNode] = [:]
        var isTerminal: Bool = false
        var matchType: DomainMatchType = .exact
        var ruleId: UUID?
        var action: RuleAction = .block
        var priority: Int = 2
    }

    private var root = TrieNode()
    /// Map of ruleId -> (pattern, action, priority, matchType) for evaluation
    private var ruleInfo: [UUID: (pattern: String, action: RuleAction, priority: Int, matchType: DomainMatchType)] = [:]

    public init() {}

    public mutating func add(rule: FirewallRule) {
        guard case .domain(let spec) = rule.type else { return }
        let pattern = spec.pattern.lowercased()
        let labels = pattern.split(separator: ".").map(String.init).reversed()

        ruleInfo[rule.id] = (pattern, rule.action, rule.priority.rawValue, spec.matchType)

        var node = root
        for label in labels {
            if node.children[label] == nil {
                node.children[label] = TrieNode()
            }
            node = node.children[label]!
        }
        node.isTerminal = true
        node.matchType = spec.matchType
        node.ruleId = rule.id
        node.action = rule.action
        node.priority = rule.priority.rawValue
    }

    public mutating func remove(id: UUID) {
        ruleInfo.removeValue(forKey: id)
        rebuildFromInfo()
    }

    /// Clear all rules.
    public mutating func removeAll() {
        root = TrieNode()
        ruleInfo = [:]
    }

    /// Evaluate domain. Returns matching rule info or nil.
    public func evaluate(domain: String) -> (action: RuleAction, priority: Int, ruleId: UUID)? {
        let normalizedDomain = domain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedDomain.isEmpty else { return nil }

        var bestMatch: (action: RuleAction, priority: Int, ruleId: UUID)?

        // Walk the trie for each suffix of the domain (e.g., "a.b.example.com" -> "example.com", "b.example.com", "a.b.example.com")
        let parts = normalizedDomain.split(separator: ".").map(String.init)
        for startIdx in 0..<parts.count {
            let candidate = parts[startIdx...].joined(separator: ".")
            let labels = candidate.split(separator: ".").map(String.init).reversed()

            var node = root
            for label in labels {
                guard let child = node.children[label] else { break }
                node = child
            }

            if node.isTerminal, let ruleId = node.ruleId {
                let match = (action: node.action, priority: node.priority, ruleId: ruleId)

                switch node.matchType {
                case .exact:
                    // Only matches if we consumed all labels and no extra
                    if candidate == normalizedDomain {
                        if bestMatch == nil || match.priority < bestMatch!.priority {
                            bestMatch = match
                        }
                    }
                case .domainAndSubdomains:
                    // Pattern itself matches, and any subdomains
                    // "tracker.net" matches "tracker.net" and "*.tracker.net"
                    if candidate == normalizedDomain || startIdx > 0 {
                        if bestMatch == nil || match.priority < bestMatch!.priority {
                            bestMatch = match
                        }
                    }
                case .tldPlusOne:
                    // Same as domainAndSubdomains for our purposes
                    if candidate == normalizedDomain || startIdx > 0 {
                        if bestMatch == nil || match.priority < bestMatch!.priority {
                            bestMatch = match
                        }
                    }
                }
            }
        }

        return bestMatch
    }

    // MARK: - Private

    private mutating func rebuildFromInfo() {
        root = TrieNode()
        let savedInfo = ruleInfo
        ruleInfo = [:]
        for (id, info) in savedInfo {
            let rule = FirewallRule(
                type: .domain(DomainRuleSpec(pattern: info.pattern, matchType: info.matchType)),
                action: info.action,
                priority: .custom(info.priority),
                name: "Rebuilt"
            )
            ruleInfo[id] = info
            let labels = info.pattern.split(separator: ".").map(String.init).reversed()
            var node = root
            for label in labels {
                if node.children[label] == nil {
                    node.children[label] = TrieNode()
                }
                node = node.children[label]!
            }
            node.isTerminal = true
            node.matchType = info.matchType
            node.ruleId = id
            node.action = info.action
            node.priority = info.priority
        }
    }
}
