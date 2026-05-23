// IntegrationTests.swift — Phantomborder Integration Tests
// End-to-end integration tests for traffic routing, DNS, WebRTC, kill switch, etc.
//
// SPDX-License-Identifier: MIT

import XCTest
import Foundation
import CoreProxy
import TunnelEngine
import FirewallEngine
import IdentityRotator
@testable import SecurityHardening

// MARK: - Test 1: Traffic Routing Verification (No Leaks)

/// Verify ALL system traffic routes through proxy — no bypasses.
final class TrafficRoutingTests: XCTestCase {

    var firewall: FirewallEngine!
    var killSwitch: KillSwitch!
    var leakDetector: LeakDetector!

    override func setUp() {
        firewall = FirewallEngine(defaultAction: .block)
        killSwitch = KillSwitch()
        leakDetector = LeakDetector()
    }

    override func tearDown() {
        killSwitch.reset()
        leakDetector.clearLeaks()
    }

    // 1a. All connections default to blocked (no proxy = no traffic)
    func testDefaultActionBlocksAllTraffic() {
        let connection = ConnectionInfo(remoteEndpoint: "93.184.216.34:443")
        let decision = firewall.evaluate(connection: connection)

        XCTAssertEqual(decision, .block(reason: "Default action: block"))
    }

    // 1b. Allowed connections are routed through tunnel
    func testAllowedConnectionIsProxied() {
        firewall.addRule(FirewallRule(
            name: "Allow HTTPS",
            action: .allow,
            matchType: .port,
            pattern: "443"
        ))

        let connection = ConnectionInfo(remoteEndpoint: "93.184.216.34:443")
        let decision = firewall.evaluate(connection: connection)

        XCTAssertEqual(decision, .allowTunnel)
        XCTAssertFalse(leakDetector.checkTrafficLeak(connection: ConnectionInfo(
            remoteEndpoint: "93.184.216.34:443",
            isProxied: true
        )))
    }

    // 1c. Non-proxied connections are detected as leaks
    func testNonProxiedConnectionDetectedAsLeak() {
        let connection = ConnectionInfo(
            remoteEndpoint: "93.184.216.34:80",
            isProxied: false
        )

        XCTAssertTrue(leakDetector.checkTrafficLeak(connection: connection))
        XCTAssertEqual(leakDetector.leaks.count, 1)
        XCTAssertEqual(leakDetector.leaks.first?.type, .traffic)
    }

    // 1d. Multiple connections — verify no bypass
    func testMultipleConnectionsNoBypass() {
        firewall.addRule(FirewallRule(
            name: "Allow HTTPS only",
            action: .allow,
            matchType: .port,
            pattern: "443"
        ))

        let testConnections = [
            ConnectionInfo(remoteEndpoint: "example.com:443", isProxied: true),
            ConnectionInfo(remoteEndpoint: "tracker.example.com:80", isProxied: false),
            ConnectionInfo(remoteEndpoint: "ads.example.com:8080", isProxied: false),
            ConnectionInfo(remoteEndpoint: "safe.example.com:443", isProxied: true),
            ConnectionInfo(remoteEndpoint: "192.168.1.1:53", isProxied: false),  // DNS leak
        ]

        var leakCount = 0
        var proxiedCount = 0

        for conn in testConnections {
            let decision = firewall.evaluate(connection: conn)
            if leakDetector.checkTrafficLeak(connection: conn) {
                leakCount += 1
            }
            if case .allowTunnel = decision {
                proxiedCount += 1
            }
        }

        XCTAssertEqual(proxiedCount, 2)  // Only the two HTTPS connections
        XCTAssertEqual(leakCount, 3)     // HTTP, ads, and DNS bypassed
    }

    // 1e. Kill switch blocks traffic when tunnel is down
    func testKillSwitchBlocksWhenActivated() {
        killSwitch.arm()
        killSwitch.activate(reason: "Tunnel dropped")

        let connection = ConnectionInfo(remoteEndpoint: "93.184.216.34:443")
        XCTAssertTrue(killSwitch.shouldBlock(connection: connection))
        XCTAssertEqual(killSwitch.connectionsBlocked, 1)
    }

    // 1f. Kill switch allows tunnel maintenance connections
    func testKillSwitchAllowsTunnelMaintenance() {
        killSwitch.arm()
        killSwitch.activate(reason: "Tunnel dropped")

        let maintenanceConn = ConnectionInfo(
            remoteEndpoint: "relay.phantomborder.io:443",
            isProxied: true
        )
        XCTAssertFalse(killSwitch.shouldBlock(connection: maintenanceConn, isTunnelConnection: true))
    }
}
