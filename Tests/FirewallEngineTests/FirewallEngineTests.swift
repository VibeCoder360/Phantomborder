import XCTest
@testable import FirewallEngine
@testable import CoreProxy

/// Tests for the firewall rule engine.
@available(macOS 15.0, *)
@MainActor
final class RuleEngineTests: XCTestCase {

    func testNoRulesReturnsDirect() {
        let engine = RuleEngine()
        let flow = FlowInfo(
            remoteHost: "example.com",
            remotePort: 443,
            localHost: "127.0.0.1",
            localPort: 12345,
            protocolType: .tcp
        )
        let decision = engine.evaluate(flow: flow)
        XCTAssertEqual(decision, .direct)
    }

    func testBlockRuleBlocksTraffic() {
        let engine = RuleEngine()
        engine.addRule(FirewallRule(
            name: "Block evil",
            action: .block,
            remoteHost: "evil.com"
        ))
        let flow = FlowInfo(
            remoteHost: "evil.com",
            remotePort: 443,
            localHost: "127.0.0.1",
            localPort: 12345,
            protocolType: .tcp
        )
        let decision = engine.evaluate(flow: flow)
        XCTAssertTrue(decision.isBlocked)
    }

    func testPriorityOrdering() {
        let engine = RuleEngine()
        // Lower priority number = higher priority
        engine.addRule(FirewallRule(name: "Allow", action: .allow, priority: 100))
        engine.addRule(FirewallRule(name: "Block", action: .block, priority: 1))
        let flow = FlowInfo(
            remoteHost: "example.com",
            remotePort: 443,
            localHost: "127.0.0.1",
            localPort: 12345,
            protocolType: .tcp
        )
        let decision = engine.evaluate(flow: flow)
        XCTAssertTrue(decision.isBlocked) // Block rule (priority 1) wins
    }

    func testDisabledRuleIsSkipped() {
        let engine = RuleEngine()
        engine.addRule(FirewallRule(name: "Disabled Block", action: .block, enabled: false))
        let flow = FlowInfo(
            remoteHost: "example.com",
            remotePort: 443,
            localHost: "127.0.0.1",
            localPort: 12345,
            protocolType: .tcp
        )
        let decision = engine.evaluate(flow: flow)
        XCTAssertEqual(decision, .direct)
    }

    func testRemoveRule() {
        let engine = RuleEngine()
        let rule = FirewallRule(name: "Block test", action: .block)
        engine.addRule(rule)
        engine.removeRule(id: rule.id)

        let flow = FlowInfo(
            remoteHost: "test.com",
            remotePort: 80,
            localHost: "127.0.0.1",
            localPort: 12345,
            protocolType: .tcp
        )
        let decision = engine.evaluate(flow: flow)
        XCTAssertEqual(decision, .direct)
    }

    func testCIDRMatching() {
        let engine = RuleEngine()
        engine.addRule(FirewallRule(
            name: "Block 10.0.0.0/8",
            action: .block,
            remoteHost: "10.0.0.0/8"
        ))
        let flow = FlowInfo(
            remoteHost: "10.1.2.3",
            remotePort: 443,
            localHost: "127.0.0.1",
            localPort: 12345,
            protocolType: .tcp
        )
        let decision = engine.evaluate(flow: flow)
        XCTAssertTrue(decision.isBlocked)
    }
}
