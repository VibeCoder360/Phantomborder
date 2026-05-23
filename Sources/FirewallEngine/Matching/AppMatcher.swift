// AppMatcher.swift — Phantomborder FirewallEngine
// Per-application rule matching via bundle ID and audit token.

import Foundation

#if canImport(AppKit)
import AppKit
#endif

/// Synchronous per-app matcher.
public struct AppMatcherSync: Sendable {
    private struct Entry: Sendable {
        let spec: AppRuleSpec
        let ruleId: UUID
        let action: RuleAction
        let priority: Int
    }

    private var entries: [Entry] = []

    /// Cache of PID -> bundleID for audit token lookups.
    /// Not persisted — rebuilt on each evaluation or on app change.
    private var pidCache: [pid_t: String] = [:]

    public init() {}

    public mutating func add(rule: FirewallRule) {
        guard case .app(let spec) = rule.type else { return }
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

    /// Resolve a PID to a bundle identifier.
    public func resolveBundleID(for pid: pid_t) -> String? {
        // Check cache first
        if let cached = pidCache[pid] { return cached }

        #if canImport(AppKit)
        // Use NSRunningApplication for resolution
        if let app = NSRunningApplication(processIdentifier: pid) {
            let bundleID = app.bundleIdentifier
            return bundleID
        }
        #endif

        // Fallback: check /proc (not available on macOS) or use sysctl
        // On macOS, NSRunningApplication is the primary mechanism
        return nil
    }

    /// Evaluate a connection against app rules.
    public func evaluate(
        appBundleId: String?,
        auditTokenPID: pid_t?
    ) -> (action: RuleAction, priority: Int, ruleId: UUID)? {
        for entry in entries {
            var matches = false

            // Match by bundle ID
            if let entryBundleId = entry.spec.bundleIdentifier,
               let connBundleId = appBundleId {
                matches = entryBundleId == connBundleId ||
                          connBundleId.hasSuffix("." + entryBundleId)
            }

            // Match by audit token PID
            if !matches, let entryPID = entry.spec.auditTokenPID,
               let connPID = auditTokenPID {
                matches = entryPID == connPID
            }

            // Match by resolving PID to bundle ID
            if !matches, let connPID = auditTokenPID,
               let entryBundleId = entry.spec.bundleIdentifier {
                if let resolved = resolveBundleID(for: connPID) {
                    matches = entryBundleId == resolved ||
                              resolved.hasSuffix("." + entryBundleId)
                }
            }

            if matches {
                return (action: entry.action, priority: entry.priority, ruleId: entry.ruleId)
            }
        }
        return nil
    }
}
