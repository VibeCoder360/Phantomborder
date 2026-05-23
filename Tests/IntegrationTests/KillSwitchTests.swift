// KillSwitchTests.swift — Phantomborder Integration Tests
// Verify kill switch blocks ALL traffic when tunnel drops.
//
// SPDX-License-Identifier: MIT

import XCTest
import Foundation
import CoreProxy
@testable import SecurityHardening

// MARK: - Test 6: Kill Switch Validation

final class KillSwitchTests: XCTestCase {

    var killSwitch: KillSwitch!

    override func setUp() {
        killSwitch = KillSwitch()
    }

    override func tearDown() {
        killSwitch.reset()
    }

    // 6a. Kill switch starts inactive
    func testInitialState() {
        XCTAssertEqual(killSwitch.currentState, .inactive)
        XCTAssertFalse(killSwitch.isBlocking)
        XCTAssertNil(killSwitch.reason)
        XCTAssertEqual(killSwitch.connectionsBlocked, 0)
    }

    // 6b. Arming transitions to monitoring
    func testArming() {
        killSwitch.arm()
        XCTAssertEqual(killSwitch.currentState, .monitoring)
        XCTAssertFalse(killSwitch.isBlocking)
    }

    // 6c. Activation blocks all traffic
    func testActivationBlocksAll() {
        killSwitch.arm()
        killSwitch.activate(reason: "Tunnel dropped")

        XCTAssertEqual(killSwitch.currentState, .activated)
        XCTAssertTrue(killSwitch.isBlocking)
        XCTAssertEqual(killSwitch.reason, "Tunnel dropped")

        // Test various connection types
        let connections = [
            ConnectionInfo(remoteEndpoint: "example.com:443"),
            ConnectionInfo(remoteEndpoint: "8.8.8.8:53"),
            ConnectionInfo(remoteEndpoint: "192.168.1.1:80"),
            ConnectionInfo(remoteEndpoint: "api.stripe.com:443"),
        ]

        for conn in connections {
            XCTAssertTrue(killSwitch.shouldBlock(connection: conn))
        }

        XCTAssertEqual(killSwitch.connectionsBlocked, 4)
    }

    // 6d. Kill switch allows tunnel maintenance
    func testAllowsTunnelMaintenance() {
        killSwitch.arm()
        killSwitch.activate(reason: "Tunnel dropped")

        let maintenance = ConnectionInfo(
            remoteEndpoint: "relay.phantomborder.io:443",
            isProxied: true
        )
        XCTAssertFalse(killSwitch.shouldBlock(connection: maintenance, isTunnelConnection: true))
    }

    // 6e. Deactivation allows traffic again
    func testDeactivation() {
        killSwitch.arm()
        killSwitch.activate(reason: "Tunnel dropped")
        XCTAssertTrue(killSwitch.isBlocking)

        killSwitch.deactivate()
        XCTAssertFalse(killSwitch.isBlocking)
        XCTAssertEqual(killSwitch.currentState, .monitoring)

        let conn = ConnectionInfo(remoteEndpoint: "example.com:443")
        XCTAssertFalse(killSwitch.shouldBlock(connection: conn))
    }

    // 6f. User disable bypasses kill switch
    func testUserDisable() {
        killSwitch.arm()
        killSwitch.activate(reason: "Tunnel dropped")
        XCTAssertTrue(killSwitch.isBlocking)

        killSwitch.userDisable()
        XCTAssertEqual(killSwitch.currentState, .userDisabled)
        XCTAssertFalse(killSwitch.isBlocking)
    }

    // 6g. Verify no leaks while active
    func testVerifyNoLeaksWhileActive() {
        killSwitch.arm()
        killSwitch.activate(reason: "Tunnel dropped")

        let connections = [
            ConnectionInfo(remoteEndpoint: "a.com:443", isProxied: true),
            ConnectionInfo(remoteEndpoint: "b.com:443", isProxied: false),
            ConnectionInfo(remoteEndpoint: "c.com:443", isProxied: true),
        ]

        let leaks = killSwitch.verifyNoLeaks(connections: connections)
        XCTAssertEqual(leaks.count, 1)
        XCTAssertEqual(leaks.first?.remoteEndpoint, "b.com:443")
    }

    // 6h. Multiple activate/deactivate cycles
    func testMultipleCycles() {
        for i in 0..<5 {
            killSwitch.arm()
            killSwitch.activate(reason: "Cycle \(i)")
            XCTAssertTrue(killSwitch.isBlocking)

            let conn = ConnectionInfo(remoteEndpoint: "example.com:443")
            XCTAssertTrue(killSwitch.shouldBlock(connection: conn))

            killSwitch.deactivate()
            XCTAssertFalse(killSwitch.isBlocking)
            XCTAssertFalse(killSwitch.shouldBlock(connection: conn))
        }
    }

    // 6i. Event emission on activation
    func testEventEmission() {
        var receivedEvents: [TrafficEvent] = []
        let subId = CoreProxy.subscribe { event in
            if case .killSwitchActivated = event {
                receivedEvents.append(event)
            }
        }
        defer { CoreProxy.unsubscribe(subId) }

        killSwitch.activate(reason: "Test activation")

        XCTAssertEqual(receivedEvents.count, 1)
    }
}
