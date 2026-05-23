// SecurityTests.swift — Phantomborder Security Tests
// Deep security testing: header leaks, TLS fingerprint consistency, firewall rules.
//
// SPDX-License-Identifier: MIT

import XCTest
import Foundation
import CoreProxy
import FirewallEngine
@testable import SecurityHardening

// MARK: - Header Leak Tests

final class HeaderLeakTests: XCTestCase {

    var leakDetector: LeakDetector!

    override func setUp() {
        leakDetector = LeakDetector()
    }

    override func tearDown() {
        leakDetector.clearLeaks()
    }

    // Check that identifying headers are detected
    func testXForwardedForDetected() {
        let headers = [
            "X-Forwarded-For": "203.0.113.42",
            "Content-Type": "application/json",
        ]
        let leaks = leakDetector.checkHeaders(headers: headers)
        XCTAssertEqual(leaks.count, 1)
        XCTAssertEqual(leaks.first?.type, .header)
    }

    func testViaHeaderDetected() {
        let headers = [
            "Via": "1.1 proxy.example.com",
            "Accept": "application/json",
        ]
        let leaks = leakDetector.checkHeaders(headers: headers)
        XCTAssertEqual(leaks.count, 1)
    }

    func testXRealIPDetected() {
        let headers = [
            "X-Real-IP": "203.0.113.42",
            "Host": "example.com",
        ]
        let leaks = leakDetector.checkHeaders(headers: headers)
        XCTAssertEqual(leaks.count, 1)
    }

    func testCleanHeadersNoLeaks() {
        let headers = [
            "Content-Type": "application/json",
            "Accept": "text/html",
            "Host": "example.com",
            "Accept-Language": "en-US",
        ]
        let leaks = leakDetector.checkHeaders(headers: headers)
        XCTAssertTrue(leaks.isEmpty)
    }

    func testMultipleHeaderLeaks() {
        let headers = [
            "X-Forwarded-For": "203.0.113.42",
            "Via": "1.1 proxy",
            "X-Real-IP": "203.0.113.42",
        ]
        let leaks = leakDetector.checkHeaders(headers: headers)
        XCTAssertEqual(leaks.count, 3)
    }
}

// MARK: - Firewall Rule Tests

final class FirewallRuleTests: XCTestCase {

    var firewall: FirewallEngine!

    override func setUp() {
        firewall = FirewallEngine(defaultAction: .block)
    }

    // Rule priority ordering
    func testRulePriority() {
        // Block tracker first
        firewall.insertRule(FirewallRule(
            name: "Block tracker",
            action: .block,
            matchType: .domain,
            pattern: "tracker"
        ), at: 0)

        // Allow all as catch-all
        firewall.addRule(FirewallRule(
            name: "Allow all",
            action: .allow,
            matchType: .domain,
            pattern: "example"
        ))

        let trackerConn = ConnectionInfo(
            remoteEndpoint: "tracker.example.com:443",
            resolvedDomain: "tracker.example.com"
        )
        let normalConn = ConnectionInfo(
            remoteEndpoint: "example.com:443",
            resolvedDomain: "example.com"
        )

        XCTAssertEqual(firewall.evaluate(connection: trackerConn), .block(reason: "Blocked by rule 'Block tracker'"))
        XCTAssertEqual(firewall.evaluate(connection: normalConn), .allowTunnel)
    }

    // IP-based rules
    func testIPBasedRules() {
        firewall.addRule(FirewallRule(
            name: "Allow internal",
            action: .direct,
            matchType: .ip,
            pattern: "192.168"
        ))

        let internalConn = ConnectionInfo(remoteEndpoint: "192.168.1.1:80")
        let externalConn = ConnectionInfo(remoteEndpoint: "93.184.216.34:443")

        XCTAssertEqual(firewall.evaluate(connection: internalConn), .direct)
        XCTAssertEqual(firewall.evaluate(connection: externalConn), .block(reason: "Default action: block"))
    }

    // Protocol-based rules
    func testProtocolRules() {
        firewall.addRule(FirewallRule(
            name: "Allow TCP",
            action: .allow,
            matchType: .protocol,
            pattern: "TCP"
        ))

        let tcpConn = ConnectionInfo(remoteEndpoint: "example.com:443", transportProtocol: "TCP")
        let udpConn = ConnectionInfo(remoteEndpoint: "example.com:443", transportProtocol: "UDP")

        XCTAssertEqual(firewall.evaluate(connection: tcpConn), .allowTunnel)
        XCTAssertEqual(firewall.evaluate(connection: udpConn), .block(reason: "Default action: block"))
    }

    // Rule conflict detection
    func testRuleCRUD() {
        let rule1 = FirewallRule(name: "Rule 1", action: .allow, matchType: .domain, pattern: "a.com")
        let rule2 = FirewallRule(name: "Rule 2", action: .block, matchType: .domain, pattern: "b.com")

        firewall.addRule(rule1)
        firewall.addRule(rule2)
        XCTAssertEqual(firewall.getRules().count, 2)

        firewall.removeRule(id: rule1.id)
        XCTAssertEqual(firewall.getRules().count, 1)

        firewall.clearRules()
        XCTAssertTrue(firewall.getRules().isEmpty)
    }

    // Preset loading
    func testPresetLoading() {
        firewall.loadPreset(.ads)
        firewall.loadPreset(.trackers)

        let rules = firewall.getRules()
        XCTAssertGreaterThan(rules.count, 5)

        // Verify DoubleClick is blocked
        let doubleClickConn = ConnectionInfo(
            remoteEndpoint: "doubleclick.net:443",
            resolvedDomain: "doubleclick.net"
        )
        if case .block = firewall.evaluate(connection: doubleClickConn) {
            // Correct
        } else {
            XCTFail("DoubleClick should be blocked")
        }
    }

    // Stats tracking
    func testStatsTracking() {
        firewall.addRule(FirewallRule(
            name: "Allow HTTPS",
            action: .allow,
            matchType: .port,
            pattern: "443"
        ))

        // 5 allowed + 3 blocked
        for _ in 0..<5 {
            _ = firewall.evaluate(connection: ConnectionInfo(remoteEndpoint: "x.com:443"))
        }
        for _ in 0..<3 {
            _ = firewall.evaluate(connection: ConnectionInfo(remoteEndpoint: "y.com:80"))
        }

        let stats = firewall.getStats()
        XCTAssertEqual(stats.allowed, 5)
        XCTAssertEqual(stats.blocked, 3)
    }
}

// MARK: - Comprehensive Security Audit Tests

final class SecurityAuditTests: XCTestCase {

    func testFullSecurityAudit() {
        let hardening = SecurityHardening()

        // Simulate some connections
        let connections = [
            ConnectionInfo(remoteEndpoint: "example.com:443", isProxied: true),
            ConnectionInfo(remoteEndpoint: "leak.example.com:80", isProxied: false),
        ]

        let result = hardening.runSecurityAudit(connections: connections)

        XCTAssertFalse(result.isSecure)
        XCTAssertEqual(result.trafficLeaks.count, 1)
    }

    func testCleanSecurityAudit() {
        let hardening = SecurityHardening()

        let connections = [
            ConnectionInfo(remoteEndpoint: "example.com:443", isProxied: true),
            ConnectionInfo(remoteEndpoint: "api.example.com:443", isProxied: true),
        ]

        let result = hardening.runSecurityAudit(connections: connections)

        XCTAssertTrue(result.isSecure)
        XCTAssertTrue(result.trafficLeaks.isEmpty)
    }
}
