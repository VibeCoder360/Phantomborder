# Phantomborder — Integration Testing & Security Hardening

## T8 Deliverable

This workspace contains the **SecurityHardening** module and comprehensive
**Integration Test Suite** for the Phantomborder anonymizing firewall.

### Module: SecurityHardening

New module providing:
- **KillSwitch** — blocks ALL traffic when tunnel drops (no fallback to direct)
- **LeakDetector** — detects DNS leaks, WebRTC leaks, traffic bypasses, header leaks
- **MemoryMonitor** — tracks process memory for leak detection over time
- **SecurityHardening** — facade combining all three for comprehensive audit

### Integration Tests

Covers all 8 requirements from T8:

| # | Requirement | Test File | Test Count |
|---|---|---|---|
| 1 | Traffic routing (no leaks) | `TrafficRoutingTests.swift` | 6 |
| 2 | DNS leak detection | `DNSLeakTests.swift` | 6 |
| 3 | WebRTC leak detection | `WebRTCLeakTests.swift` | 6 |
| 4 | Fingerprint variation | `FingerprintTests.swift` | 8 |
| 5 | Performance benchmarks | `PerformanceBenchmarkTests.swift` | 3 |
| 6 | Kill switch validation | `KillSwitchTests.swift` | 9 |
| 7 | Stress test concurrent | `StressTests.swift` | 3 |
| 8 | Memory leak detection | `MemoryLeakTests.swift` | 5 |

**Total: 46 integration tests**

### Architecture

The SecurityHardening module integrates with:
- **CoreProxy**: `FlowInfo`, `TrafficDecision`, `ProviderConfig`
- **TunnelEngine**: tunnel state monitoring
- **FirewallEngine**: rule evaluation, decision enforcement
- **IdentityRotator**: fingerprint generation and rotation

### Building

Add to the T3 workspace Package.swift:

```swift
.target(
    name: "SecurityHardening",
    dependencies: ["CoreProxy", "TunnelEngine", "FirewallEngine"],
    path: "Sources/SecurityHardening",
    swiftSettings: [.swiftLanguageMode(.v5)]
),
.testTarget(
    name: "IntegrationTests",
    dependencies: ["CoreProxy", "TunnelEngine", "FirewallEngine", "IdentityRotator", "SecurityHardening"],
    path: "Tests/IntegrationTests",
    swiftSettings: [.swiftLanguageMode(.v5)]
),
.testTarget(
    name: "SecurityTests",
    dependencies: ["CoreProxy", "FirewallEngine", "SecurityHardening"],
    path: "Tests/SecurityTests",
    swiftSettings: [.swiftLanguageMode(.v5)]
),
.testTarget(
    name: "PerformanceTests",
    dependencies: ["CoreProxy", "TunnelEngine", "FirewallEngine", "SecurityHardening"],
    path: "Tests/PerformanceTests",
    swiftSettings: [.swiftLanguageMode(.v5)]
),
```

Then: `swift test --filter IntegrationTests --filter SecurityTests --filter PerformanceTests`
