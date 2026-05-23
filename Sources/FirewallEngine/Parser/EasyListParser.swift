// EasyListParser.swift — Phantomborder FirewallEngine
// Parser for EasyList-compatible filter lists (ad/tracker blocking).

import Foundation

/// Errors that can occur during EasyList parsing.
public enum EasyListParseError: Error, Sendable {
    case invalidLine(String)
    case malformedOption(String)
}

/// Parsed metadata from a filter list header.
public struct FilterListMetadata: Sendable {
    public let title: String?
    public let version: String?
    public let lastModified: String?
    public let homepage: String?
    public let expires: String?
}

/// Parser for EasyList-compatible filter lists.
public enum EasyListParser: Sendable {

    // MARK: - Public API

    /// Parse an EasyList filter list and return firewall rules.
    /// - Parameters:
    ///   - content: Raw EasyList filter list text.
    ///   - category: Rule category to assign to parsed rules.
    ///   - defaultAction: Default action for matching rules (default: block).
    ///   - defaultPriority: Default priority for parsed rules (default: medium).
    /// - Returns: Array of FirewallRule generated from the filter list.
    public static func parse(
        content: String,
        category: RuleCategory = .ad,
        defaultAction: RuleAction = .blockWithLogging,
        defaultPriority: RulePriority = .medium
    ) -> [FirewallRule] {
        var rules: [FirewallRule] = []
        var metadata = FilterListMetadata(
            title: nil, version: nil, lastModified: nil, homepage: nil, expires: nil
        )

        let lines = content.components(separatedBy: .newlines)
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)

            // Skip empty lines
            guard !trimmed.isEmpty else { continue }

            // Comments and metadata
            if trimmed.hasPrefix("!") {
                parseMetadata(trimmed, metadata: &metadata)
                continue
            }

            // [Adblock Plus 2.0] header
            if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
                continue
            }

            // Exception rules (whitelist) — @@ prefix
            if trimmed.hasPrefix("@@") {
                let ruleBody = String(trimmed.dropFirst(2))
                if let domain = parseDomainFromLine(ruleBody) {
                    rules.append(createDomainRule(
                        domain: domain,
                        action: .allowWithLogging,
                        priority: .high, // exceptions override blocks
                        category: category,
                        name: "Exception: \(domain)",
                        origin: .preset
                    ))
                }
                continue
            }

            // Domain blocking rules: ||domain.com
            if trimmed.hasPrefix("||") {
                let ruleBody = String(trimmed.dropFirst(2))
                // Strip options after $
                let (domain, _) = stripOptions(ruleBody)

                if let parsedDomain = parseDomainFromLine(domain) {
                    rules.append(createDomainRule(
                        domain: parsedDomain,
                        action: defaultAction,
                        priority: defaultPriority,
                        category: category,
                        name: "Block: \(parsedDomain)",
                        origin: .preset
                    ))
                }
                continue
            }

            // IP address rules: |ip/path or exact IP
            if trimmed.hasPrefix("|") || isValidIP(String(trimmed.prefix(while: { $0 != "/" && $0 != "$" && !$0.isWhitespace }))) {
                let clean = trimmed.trimmingPrefix("|").trimmingPrefix("||")
                let (addr, _) = stripOptions(clean)
                let ipPart = String(addr.prefix(while: { $0 != "/" && $0 != "$" }))

                if isValidIP(ipPart) {
                    // Parse as CIDR if it has a prefix length
                    let cidr: String
                    if let slashIdx = ipPart.firstIndex(of: "/") {
                        cidr = String(ipPart[...slashIdx]) + "/" + String(ipPart[slashIdx...])
                    } else {
                        cidr = ipPart + "/32"
                    }

                    rules.append(FirewallRule(
                        type: .ipRange(IPRangeRuleSpec(cidr: cidr)),
                        action: defaultAction,
                        priority: defaultPriority,
                        category: category,
                        name: "Block IP: \(cidr)",
                        origin: .preset
                    ))
                }
                continue
            }

            // Regex rules: /regex/
            if trimmed.hasPrefix("/") && trimmed.hasSuffix("/") && trimmed.count > 2 {
                let regex = String(trimmed.dropFirst().dropLast())
                // Store regex as a domain pattern for now (limited regex support)
                // Full regex evaluation would need NSRegularExpression integration
                rules.append(createDomainRule(
                    domain: regex,
                    action: defaultAction,
                    priority: defaultPriority,
                    category: category,
                    name: "Regex: \(regex)",
                    matchType: .exact,
                    origin: .preset
                ))
                continue
            }

            // Plain domain (no prefix) — treat as exact domain match
            if !trimmed.contains("/") && !trimmed.contains("$") && trimmed.contains(".") {
                rules.append(createDomainRule(
                    domain: trimmed,
                    action: defaultAction,
                    priority: defaultPriority,
                    category: category,
                    name: "Block: \(trimmed)",
                    origin: .preset
                ))
            }
        }

        return rules
    }

    /// Extract metadata from filter list content.
    public static func extractMetadata(_ content: String) -> FilterListMetadata {
        var metadata = FilterListMetadata(
            title: nil, version: nil, lastModified: nil, homepage: nil, expires: nil
        )
        for line in content.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("!") {
                parseMetadata(trimmed, metadata: &metadata)
            }
        }
        return metadata
    }

    // MARK: - Internal

    private static func parseMetadata(_ line: String, metadata: inout FilterListMetadata) {
        let lower = line.lowercased()
        if lower.hasPrefix("! title:") || lower.hasPrefix("!title:") {
            metadata.title = line.dropFirst(line.firstIndex(of: ":")!).trimmingCharacters(in: .whitespaces)
        } else if lower.hasPrefix("! version:") || lower.hasPrefix("!version:") {
            metadata.version = line.dropFirst(line.firstIndex(of: ":")!).trimmingCharacters(in: .whitespaces)
        } else if lower.hasPrefix("! last modified:") || lower.hasPrefix("!last modified:") {
            metadata.lastModified = line.dropFirst(line.firstIndex(of: ":")!).trimmingCharacters(in: .whitespaces)
        } else if lower.hasPrefix("! homepage:") || lower.hasPrefix("!homepage:") {
            metadata.homepage = line.dropFirst(line.firstIndex(of: ":")!).trimmingCharacters(in: .whitespaces)
        } else if lower.hasPrefix("! expires:") || lower.hasPrefix("!expires:") {
            metadata.expires = line.dropFirst(line.firstIndex(of: ":")!).trimmingCharacters(in: .whitespaces)
        }
    }

    private static func stripOptions(_ line: String) -> (domain: String, options: String?) {
        if let dollarIdx = line.firstIndex(of: "$") {
            let domain = String(line[..<dollarIdx])
            let options = String(line[line.index(after: dollarIdx)...])
            return (domain.trimmingCharacters(in: .whitespaces), options)
        }
        return (line.trimmingCharacters(in: .whitespaces), nil)
    }

    private static func parseDomainFromLine(_ line: String) -> String? {
        var domain = line
        // Strip ^ anchor
        if domain.hasSuffix("^") {
            domain = String(domain.dropLast())
        }
        // Strip path
        if let slashIdx = domain.firstIndex(of: "/") {
            domain = String(domain[..<slashIdx])
        }
        // Strip port
        if let colonIdx = domain.lastIndex(of: ":") {
            let portStr = String(domain[domain.index(after: colonIdx)...])
            if UInt16(portStr) != nil {
                domain = String(domain[..<colonIdx])
            }
        }
        // Strip leading dots
        domain = domain.trimmingPrefix(".")
        // Must have at least one dot
        guard domain.contains(".") && !domain.hasPrefix(" ") else { return nil }
        // Remove trailing path characters
        domain = domain.trimmingCharacters(in: CharacterSet(charactersIn: "^/"))
        return domain.isEmpty ? nil : domain.lowercased()
    }

    private static func isValidIP(_ string: String) -> Bool {
        let parts = string.split(separator: ".")
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { UInt8($0) != nil }
    }

    private static func createDomainRule(
        domain: String,
        action: RuleAction,
        priority: RulePriority,
        category: RuleCategory,
        name: String,
        matchType: DomainMatchType = .domainAndSubdomains,
        origin: RuleOrigin
    ) -> FirewallRule {
        FirewallRule(
            type: .domain(DomainRuleSpec(pattern: domain, matchType: matchType)),
            action: action,
            priority: priority,
            category: category,
            name: name,
            description: "Auto-generated from EasyList filter",
            origin: origin
        )
    }
}
