// DNSLeakTests.swift — Phantomborder Integration Tests
// Verify DNS queries route through tunnel — no plaintext leaks.
//
// SPDX-License-Identifier: MIT

import XCTest
import Foundation
import CoreProxy
import FirewallEngine
@testable import SecurityHardening

// MARK: - Test 2: DNS Leak Detection

final class DNSLeakTests: XCTestCase {

    var firewall: FirewallEngine!
    var leakDetector: LeakDetector!

    override func setUp() {
        firewall = FirewallEngine(defaultAction: .block)
        leakDetector = LeakDetector()
    }

    override func tearDown() {
        leakDetector.clearLeaks()
    }

    // 2a. DNS queries on port 53 are detected as leaks when not proxied
    func testDirectDNSQueryDetectedAsLeak() {
        let dnsConnection = ConnectionInfo(
            remoteEndpoint: "8.8.8.8:53",
            transportProtocol: "UDP",
            isProxied: false
        )

        XCTAssertTrue(leakDetector.checkTrafficLeak(connection: dnsConnection))
        let leak = leakDetector.leaks.first
        XCTAssertEqual(leak?.type, .dns)
        XCTAssertEqual(leak?.severity, .high)
    }

    // 2b. DNS through tunnel (DoH) is not a leak
    func testDNSThroughTunnelNotLeak() {
        let tunnelDNS = ConnectionInfo(
            remoteEndpoint: "dns.phantomborder.io:443",
            transportProtocol: "TCP",
            isProxied: true
        )

        XCTAssertFalse(leakDetector.checkTrafficLeak(connection: tunnelDNS))
        XCTAssertTrue(leakDetector.leaks.isEmpty)
    }

    // 2c. Firewall DNS preset blocks port 53 direct
    func testFirewallDNSSetBlocksPort53() {
        firewall.loadPreset(.dnsLeakPrevention)

        let directDNS = ConnectionInfo(
            remoteEndpoint: "8.8.8.8:53",
            transportProtocol: "UDP"
        )
        let decision = firewall.evaluate(connection: directDNS)

        // Port 53 should be blocked
        if case .block = decision {
            // Correct
        } else {
            XCTFail("Direct DNS should be blocked, got: \(decision)")
        }
    }

    // 2d. Multiple DNS queries — verify tracking
    func testMultipleDNSQueryTracking() {
        let domains = [
            "example.com", "google.com", "github.com",
            "api.stripe.com", "cdn.cloudflare.com"
        ]

        for domain in domains {
            leakDetector.recordDNSTunnelQuery(domain: domain)
        }

        for domain in domains {
            XCTAssertTrue(leakDetector.wasDNSTunneled(domain: domain))
        }

        XCTAssertFalse(leakDetector.wasDNSTunneled(domain: "unknown.com"))
    }

    // 2e. DNS leak event reporting
    func testDNSLeakEventReporting() {
        leakDetector.reportDNSLeak(domain: "tracker.example.com", leakedVia: "8.8.8.8:53")

        XCTAssertEqual(leakDetector.leaks.count, 1)
        let leak = leakDetector.leaks.first
        XCTAssertEqual(leak?.type, .dns)
        XCTAssertEqual(leak?.severity, .critical)
        XCTAssertTrue(leak?.detail.contains("tracker.example.com") == true)
    }

    // 2f. Comprehensive DNS leak scenario
    func testComprehensiveDNSLeakScenario() {
        // Simulate: user visits a website, some DNS goes through tunnel, some leaks
        leakDetector.recordDNSTunnelQuery(domain: "safe-site.com")

        let tunneledConn = ConnectionInfo(
            remoteEndpoint: "safe-site.com:443",
            transportProtocol: "TCP",
            isProxied: true,
            resolvedDomain: "safe-site.com"
        )
        XCTAssertFalse(leakDetector.checkTrafficLeak(connection: tunneledConn))

        // Now a DNS leak happens
        let leakedDNS = ConnectionInfo(
            remoteEndpoint: "8.8.8.8:53",
            transportProtocol: "UDP",
            isProxied: false
        )
        XCTAssertTrue(leakDetector.checkTrafficLeak(connection: leakedDNS))

        // Verify the report captures the DNS leak
        let report = leakDetector.generateReport()
        XCTAssertTrue(report.contains("DNS"))
    }
}
