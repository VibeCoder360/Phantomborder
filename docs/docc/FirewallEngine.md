# FirewallEngine

Parses, evaluates, and persists firewall rules.

## Overview

`FirewallEngine` evaluates intercepted network connections against user-defined rules. Rules can block, allow, or tunnel traffic based on domain, IP range, port, and protocol matching.

## Topics

### Rule Engine

- ``FirewallEngine`` — Main engine that evaluates connections against the active rule set.
- ``FirewallRule`` — A single firewall rule with match conditions and an action.
- ``RuleAction`` — Actions a rule can take: block, allow, tunnel, or tunnel_block.

### Rule Matching

- ``RuleMatch`` — Match conditions for a rule (domain pattern, IP range, ports, protocols).
- ``MatchType`` — Types of pattern matching: domain_exact, domain_wildcard, domain_suffix, ip_cidr, ip_exact, regex.

### Rule Sets

- ``RuleSet`` — A named collection of firewall rules with metadata.
- ``RuleSetManager`` — Manages loading, importing, and activating rule sets.

### Persistence

- ``RuleStore`` — SQLite-backed storage for firewall rules and rule sets via GRDB.

### Evaluation

- ``EvaluationResult`` — Result of evaluating a connection against the rule set.
- ``RulePriority`` — Priority ordering for rule evaluation.
