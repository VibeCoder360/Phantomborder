# FirewallEngine Module

The firewall rules engine for Phantomborder. Evaluates network connections against user-defined and preset rules to produce allow/block/redirect decisions.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                  FirewallEngineCore (actor)          │
│  ┌───────────┐ ┌──────────┐ ┌───────────┐ ┌──────┐ │
│  │ Domain    │ │  IP      │ │ Protocol  │ │ App  │ │
│  │ Matcher   │ │ Matcher  │ │ Matcher   │ │Match │ │
│  │ (trie)    │ │ (CIDR)   │ │ (port)    │ │      │ │
│  └─────┬─────┘ └────┬─────┘ └─────┬─────┘ └──┬───┘ │
│        └─────────────┼────────────┼──────────┘      │
│              Priority-based Conflict Resolution       │
│              (first match wins, highest priority)      │
└──────────────────────┬──────────────────────────────┘
                       │ FirewallDecision
                       ▼
              T3: Proxy Decision Handler
```

## Source Files

### Models (`Models/`)
- **Rule.swift** — `FirewallRule`, `RuleType`, `RuleAction`, `RulePriority`, `RuleCategory`, `RuleEnabledState`, `DomainRuleSpec`, `IPRangeRuleSpec`, `ProtocolRuleSpec`, `AppRuleSpec`
- **FirewallDecision.swift** — `FirewallDecision`, `DecisionContext`, `ProxyAction`, `ProtocolType`
- **RuleSet.swift** — `RuleSet` collection model

### Matching (`Matching/`)
- **DomainMatcher.swift** — Trie-based domain matching (exact, wildcard, TLD+1)
- **IPMatcher.swift** — IPv4/IPv6 CIDR range matching
- **ProtocolMatcher.swift** — Port/protocol matching + WebRTC detection
- **AppMatcher.swift** — Per-app rules via bundle ID / audit token

### Engine (`Engine/`)
- **FirewallEngineCore.swift** — Main actor-isolated engine: evaluate(), addRule(), enableRuleSet(), importFilterList()
- **RuleEditorViews.swift** — SwiftUI views for rule management UI

### Parser (`Parser/`)
- **EasyListParser.swift** — EasyList filter list parser (domain, IP, exception, comment, option rules)

### Presets (`Presets/`)
- **RulePresets.swift** — Built-in rule sets: ads (46 domains), trackers (36 domains), malware, telemetry (18 domains), privacy (WebRTC)

### Storage (`Storage/`)
- **RuleStorage.swift** — `RulePersistence` protocol, `InMemoryRuleStore` actor, `RuleRecord`/`RuleSetRecord` Codable records

## Conflict Resolution

1. Only enabled rules are evaluated
2. Rules sorted by priority (lower = higher priority)
3. First match wins
4. Same priority: most specific type wins (domain > app > IP > protocol)
5. Same priority + type: block wins over allow

## Integration with T3 (Proxy Decision Handler)

```swift
let engine = FirewallEngineCore()
await engine.loadPresets()

let context = DecisionContext(
    destinationIP: "1.2.3.4",
    destinationDomain: "ads.example.com",
    destinationPort: 443,
    protocolType: .tcp,
    appBundleId: "com.apple.Safari",
    auditTokenPID: 12345
)

let decision = await engine.evaluate(context)
switch decision.action {
case .allow: /* proxy passes traffic */
case .block: /* proxy drops connection */
case .redirect(let url): /* proxy reroutes to sinkhole */
}
```

## Pre-built Rule Sets

| Set | Domains | Default | Priority |
|-----|---------|---------|----------|
| Ad Blocker | 46 | Enabled | Medium |
| Tracker Blocker | 36 | Enabled | Medium |
| Malware Blocker | 2 + IPs | Enabled | Critical |
| Telemetry Blocker | 18 | Disabled | Medium |
| Privacy (WebRTC) | N/A | Disabled | High |

## Testing

29 test cases covering:
- Domain matching (exact, subdomains, TLD+1, case-insensitive, multi-rule priority)
- IP CIDR matching (IPv4 ranges, single host, large subnets, priority ordering)
- Protocol matching (port-specific, port ranges, WebRTC detection)
- EasyList parsing (domain blocking, exceptions, metadata, IP rules, options)
- Engine core (evaluation, conflict resolution, disabled rules, presets, stats, rule set management, multi-type)
