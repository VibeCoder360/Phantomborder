// WebRTCLeakTests.swift — Phantomborder Integration Tests
// Verify WebRTC ICE candidates do not reveal real IP.
//
// SPDX-License-Identifier: MIT

import XCTest
import Foundation
import CoreProxy
@testable import SecurityHardening

// MARK: - Test 3: WebRTC Leak Detection

final class WebRTCLeakTests: XCTestCase {

    var leakDetector: LeakDetector!
    var firewall: FirewallEngine!

    override func setUp() {
        leakDetector = LeakDetector()
        firewall = FirewallEngine(defaultAction: .block)
    }

    override func tearDown() {
        leakDetector.clearLeaks()
    }

    // 3a. WebRTC ICE candidate with real IP is detected
    func testRealIPInICECandidateDetected() {
        leakDetector.setRealIP("203.0.113.42")

        let iceCandidate = "candidate:842163049 1 udp 1677729535 203.0.113.42 54321 typ srflx"
        let isLeak = leakDetector.checkWebRTCCandidate(candidate: iceCandidate)

        XCTAssertTrue(isLeak)
        XCTAssertTrue(leakDetector.hasCriticalLeaks)
        XCTAssertEqual(leakDetector.leaks.first?.type, .webrtc)
    }

    // 3b. WebRTC ICE candidate with proxy IP is not a leak
    func testProxyIPInICECandidateNotLeak() {
        leakDetector.setRealIP("203.0.113.42")

        let iceCandidate = "candidate:842163049 1 udp 1677729535 198.51.100.99 54321 typ srflx"
        let isLeak = leakDetector.checkWebRTCCandidate(candidate: iceCandidate)

        XCTAssertFalse(isLeak)
    }

    // 3c. Private IP in ICE candidate is not a leak
    func testPrivateIPInICECandidateNotLeak() {
        leakDetector.setRealIP("203.0.113.42")

        let privateCandidates = [
            "candidate:842163049 1 udp 1677729535 192.168.1.100 54321 typ host",
            "candidate:842163049 1 udp 1677729535 10.0.0.1 54321 typ host",
            "candidate:842163049 1 udp 1677729535 172.16.0.1 54321 typ host",
            "candidate:842163049 1 udp 1677729535 127.0.0.1 54321 typ host",
        ]

        for candidate in privateCandidates {
            XCTAssertFalse(leakDetector.checkWebRTCCandidate(candidate: candidate),
                           "Private IP should not be flagged: \(candidate)")
        }

        XCTAssertTrue(leakDetector.leaks.isEmpty)
    }

    // 3d. Firewall WebRTC preset blocks STUN/TURN ports
    func testFirewallWebRTCPresetBlocksPorts() {
        firewall.loadPreset(.webRTCBlock)

        let stunConn = ConnectionInfo(
            remoteEndpoint: "stun.l.google.com:3478",
            transportProtocol: "UDP"
        )
        let turnConn = ConnectionInfo(
            remoteEndpoint: "turn.example.com:5349",
            transportProtocol: "TCP"
        )

        XCTAssertEqual(firewall.evaluate(connection: stunConn), .block(reason: "Blocked by rule 'Block WebRTC STUN'"))
        XCTAssertEqual(firewall.evaluate(connection: turnConn), .block(reason: "Blocked by rule 'Block WebRTC STUN-TLS'"))
    }

    // 3e. Multiple WebRTC candidates — only real IP leaks
    func testMultipleCandidatesOnlyRealIPLeaks() {
        leakDetector.setRealIP("203.0.113.42")

        let candidates = [
            "candidate:1 1 udp 1677729535 192.168.1.100 40000 typ host",      // Private, OK
            "candidate:1 1 udp 1677729535 198.51.100.1 40001 typ srflx",     // Proxy, OK
            "candidate:1 1 udp 1677729535 203.0.113.42 40002 typ srflx",     // REAL IP, LEAK
            "candidate:1 1 udp 1677729535 198.51.100.2 40003 typ relay",     // Relay, OK
        ]

        var leakCount = 0
        for candidate in candidates {
            if leakDetector.checkWebRTCCandidate(candidate: candidate) {
                leakCount += 1
            }
        }

        XCTAssertEqual(leakCount, 1)
    }

    // 3f. WebRTC shouldBlockWebRTC helper
    func testShouldBlockWebRTC() {
        firewall.loadPreset(.webRTCBlock)

        XCTAssertTrue(firewall.shouldBlockWebRTC(target: "stun.l.google.com:3478"))
        XCTAssertTrue(firewall.shouldBlockWebRTC(target: "turn.example.com:5349"))
    }
}
