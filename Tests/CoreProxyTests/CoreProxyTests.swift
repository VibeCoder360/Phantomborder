import XCTest
@testable import CoreProxy

/// Tests for the traffic decision engine.
/// These tests verify the ALLOW / BLOCK / DIRECT decision logic.
@available(macOS 15.0, *)
final class TrafficDecisionTests: XCTestCase {

    func testBlockDecisionIsBlocked() {
        let decision = TrafficDecision.block(reason: "test")
        XCTAssertTrue(decision.isBlocked)
        XCTAssertFalse(decision.isAllowed)
        XCTAssertFalse(decision.isDirect)
    }

    func testAllowDecisionIsAllowed() {
        let decision = TrafficDecision.allow(endpoint: "example.com")
        XCTAssertTrue(decision.isAllowed)
        XCTAssertFalse(decision.isBlocked)
        XCTAssertFalse(decision.isDirect)
    }

    func testDirectDecisionIsDirect() {
        let decision = TrafficDecision.direct
        XCTAssertTrue(decision.isDirect)
        XCTAssertFalse(decision.isBlocked)
        XCTAssertFalse(decision.isAllowed)
    }
}

/// Tests for FlowInfo and metadata extraction.
@available(macOS 15.0, *)
final class FlowInfoTests: XCTestCase {

    func testFlowInfoCreation() {
        let info = FlowInfo(
            remoteHost: "example.com",
            remotePort: 443,
            localHost: "192.168.1.1",
            localPort: 54321,
            protocolType: .tcp
        )
        XCTAssertEqual(info.remoteHost, "example.com")
        XCTAssertEqual(info.remotePort, 443)
        XCTAssertEqual(info.protocolType, .tcp)
    }

    func testFlowProtocolEquatable() {
        XCTAssertEqual(FlowProtocol.tcp, FlowProtocol.tcp)
        XCTAssertNotEqual(FlowProtocol.tcp, FlowProtocol.udp)
    }

    func testProviderConfigDefaults() {
        let config = ProviderConfig()
        XCTAssertTrue(config.proxyEnabled)
        XCTAssertEqual(config.generation, 0)
        XCTAssertEqual(config.schemaVersion, 1)
    }

    func testTrafficRuleMatching() {
        let rule = TrafficRule(
            name: "Block tracking",
            hostPattern: "*.tracker.com",
            enabled: true
        )
        XCTAssertTrue(rule.enabled)
        XCTAssertNotNil(rule.hostPattern)
        XCTAssertEqual(rule.id.uuidString.count, 36)
    }
}
