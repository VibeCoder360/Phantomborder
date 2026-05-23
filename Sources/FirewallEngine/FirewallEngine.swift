// FirewallEngine.swift — Phantomborder FirewallEngine
// Module entry point. Public types are automatically available from FirewallEngine.
// This file documents the public API surface.

import Foundation

/// FirewallEngine module provides the rules evaluation engine for Phantomborder.
///
/// Quick Start:
/// ```swift
/// let engine = FirewallEngineCore()
/// await engine.loadPresets()
/// let decision = await engine.evaluate(context)
/// ```
///
/// Key types:
/// - `FirewallEngineCore` — main evaluation engine (actor)
/// - `FirewallRule` / `RuleSet` — data models
/// - `FirewallDecision` / `DecisionContext` — evaluation I/O
/// - `EasyListParser` — filter list parser
/// - `RulePresets` — built-in rule sets
/// - `InMemoryRuleStore` — persistence backend (in-memory for testing)
/// - `DomainMatcherSync` / `IPMatcherSync` / `ProtocolMatcherSync` / `AppMatcherSync` — matchers
///
/// Integration with T3 (proxy decision handler):
/// The engine outputs `FirewallDecision` objects that the proxy handler consumes
/// to allow/block/redirect traffic.
