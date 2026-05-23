// Tests for WebRTCLeakPreventor

import Testing
import Foundation
@testable import IdentityRotator
@testable import CoreProxy

// MARK: - WebRTC Leak Prevention Tests

@Test func webrtcPreventorBlocksGoogleSTUN() async {
    let preventor = WebRTCLeakPreventor(isEnabled: true, aggressiveBlocking: false)

    let shouldBlock = await preventor.shouldBlockConnection(
        remoteHost: "stun.l.google.com",
        remotePort: 19302
    )
    #expect(shouldBlock)
}

@Test func webrtcPreventorBlocksSTUNPortsAggressive() async {
    let preventor = WebRTCLeakPreventor(isEnabled: true, aggressiveBlocking: true)

    // Any host on STUN port should be blocked in aggressive mode
    let shouldBlock = await preventor.shouldBlockConnection(
        remoteHost: "unknown.server.com",
        remotePort: 3478
    )
    #expect(shouldBlock)
}

@Test func webrtcPreventorDoesNotBlockNormalTraffic() async {
    let preventor = WebRTCLeakPreventor(isEnabled: true, aggressiveBlocking: false)

    let shouldNotBlock = await preventor.shouldBlockConnection(
        remoteHost: "api.example.com",
        remotePort: 443
    )
    #expect(!shouldNotBlock)
}

@Test func webrtcPreventorDisabledAllowsAll() async {
    let preventor = WebRTCLeakPreventor(isEnabled: false, aggressiveBlocking: true)

    let shouldNotBlock = await preventor.shouldBlockConnection(
        remoteHost: "stun.l.google.com",
        remotePort: 19302
    )
    #expect(!shouldNotBlock)
}

@Test func webrtcPreventorGeneratesFirewallRules() async {
    let preventor = WebRTCLeakPreventor(isEnabled: true, aggressiveBlocking: true)

    let rules = await preventor.generateFirewallRules()
    #expect(!rules.isEmpty)

    // Should have rules for Google STUN servers
    let hasGoogleSTUN = rules.contains {
        $0.description.contains("stun.l.google.com")
    }
    #expect(hasGoogleSTUN)

    // Should have port-based rules in aggressive mode
    let hasPortRule = rules.contains {
        $0.description.contains("port 3478")
    }
    #expect(hasPortRule)
}

@Test func webrtcPreventorNoRulesWhenDisabled() async {
    let preventor = WebRTCLeakPreventor(isEnabled: false)

    let rules = await preventor.generateFirewallRules()
    #expect(rules.isEmpty)
}

@Test func webrtcPreventorTracksBlockedCount() async {
    let preventor = WebRTCLeakPreventor(isEnabled: true, aggressiveBlocking: true)

    _ = await preventor.shouldBlockConnection(
        remoteHost: "stun.l.google.com", remotePort: 19302
    )
    _ = await preventor.shouldBlockConnection(
        remoteHost: "stun1.l.google.com", remotePort: 19302
    )

    let count = await preventor.getBlockedCount()
    #expect(count == 2)
}

@Test func webrtcPreventorResetsStats() async {
    let preventor = WebRTCLeakPreventor(isEnabled: true, aggressiveBlocking: true)

    _ = await preventor.shouldBlockConnection(
        remoteHost: "stun.l.google.com", remotePort: 19302
    )
    await preventor.resetStats()

    let count = await preventor.getBlockedCount()
    #expect(count == 0)
}

@Test func webrtcPreventorCustomRules() async {
    let preventor = WebRTCLeakPreventor(isEnabled: true, aggressiveBlocking: false)

    await preventor.addCustomRules([
        WebRTCBlockRule(domain: "custom.stun.server", port: 3478)
    ])

    let shouldBlock = await preventor.shouldBlockConnection(
        remoteHost: "custom.stun.server",
        remotePort: 3478
    )
    #expect(shouldBlock)
}

@Test func webrtcPreventorToggleEnabled() async {
    let preventor = WebRTCLeakPreventor(isEnabled: false)

    // Initially disabled
    let block1 = await preventor.shouldBlockConnection(
        remoteHost: "stun.l.google.com", remotePort: 19302
    )
    #expect(!block1)

    // Enable
    await preventor.setEnabled(true)

    let block2 = await preventor.shouldBlockConnection(
        remoteHost: "stun.l.google.com", remotePort: 19302
    )
    #expect(block2)
}
