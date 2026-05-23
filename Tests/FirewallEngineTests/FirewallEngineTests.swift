import XCTest
@testable import FirewallEngine

// MARK: - Domain Matcher Tests

final class DomainMatcherTests: XCTestCase {

    var matcher: DomainMatcherSync!

    override func setUp() {
        super.setUp()
        matcher = DomainMatcherSync()
    }

    func testExactDomainMatch() {
        let rule = FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "ads.example.com", matchType: .exact)),
            action: .block,
            name: "Block ads.example.com"
        )
        matcher.add(rule: rule)

        let result = matcher.evaluate(domain: "ads.example.com")
        XCTAssertNotNil(result)
        XCTAssertEqual(result?.action, .block)

        let noMatch = matcher.evaluate(domain: "sub.ads.example.com")
        XCTAssertNil(noMatch)
    }

    func testDomainAndSubdomains() {
        let rule = FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "tracker.net", matchType: .domainAndSubdomains)),
            action: .block,
            name: "Block tracker.net"
        )
        matcher.add(rule: rule)

        XCTAssertNotNil(matcher.evaluate(domain: "tracker.net"))
        XCTAssertNotNil(matcher.evaluate(domain: "sub.tracker.net"))
        XCTAssertNotNil(matcher.evaluate(domain: "a.b.tracker.net"))
        XCTAssertNil(matcher.evaluate(domain: "notracker.net"))
    }

    func testTLDPlusOne() {
        let rule = FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "example.com", matchType: .tldPlusOne)),
            action: .block,
            name: "Block example.com"
        )
        matcher.add(rule: rule)

        XCTAssertNotNil(matcher.evaluate(domain: "example.com"))
        XCTAssertNotNil(matcher.evaluate(domain: "www.example.com"))
        XCTAssertNotNil(matcher.evaluate(domain: "api.v2.example.com"))
        XCTAssertNil(matcher.evaluate(domain: "notexample.com"))
    }

    func testCaseInsensitive() {
        let rule = FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "ADS.Example.COM", matchType: .exact)),
            action: .block,
            name: "Block AD"
        )
        matcher.add(rule: rule)

        XCTAssertNotNil(matcher.evaluate(domain: "ads.example.com"))
        XCTAssertNotNil(matcher.evaluate(domain: "ADS.EXAMPLE.COM"))
    }

    func testMultipleRules() {
        let lowRule = FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "example.com", matchType: .domainAndSubdomains)),
            action: .allow,
            priority: .low,
            name: "Allow example.com"
        )
        let highRule = FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "ads.example.com", matchType: .exact)),
            action: .block,
            priority: .high,
            name: "Block ads.example.com"
        )
        matcher.add(rule: lowRule)
        matcher.add(rule: highRule)

        // Higher priority (block) should win
        let result = matcher.evaluate(domain: "ads.example.com")
        XCTAssertNotNil(result)
        XCTAssertEqual(result?.action, .block)
        XCTAssertEqual(result?.priority, 1) // high = 1
    }
}

// MARK: - IP Matcher Tests

final class IPMatcherTests: XCTestCase {

    var matcher: IPMatcherSync!

    override func setUp() {
        super.setUp()
        matcher = IPMatcherSync()
    }

    func testIPv4CIDRMatch() {
        let rule = FirewallRule(
            type: .ipRange(IPRangeRuleSpec(cidr: "192.168.1.0/24")),
            action: .block,
            name: "Block 192.168.1.0/24"
        )
        matcher.add(rule: rule)

        XCTAssertNotNil(matcher.evaluate(ip: "192.168.1.1"))
        XCTAssertNotNil(matcher.evaluate(ip: "192.168.1.254"))
        XCTAssertNil(matcher.evaluate(ip: "192.168.2.1"))
        XCTAssertNil(matcher.evaluate(ip: "10.0.0.1"))
    }

    func testIPv4SingleHost() {
        let rule = FirewallRule(
            type: .ipRange(IPRangeRuleSpec(cidr: "10.0.0.5/32")),
            action: .block,
            name: "Block single host"
        )
        matcher.add(rule: rule)

        XCTAssertNotNil(matcher.evaluate(ip: "10.0.0.5"))
        XCTAssertNil(matcher.evaluate(ip: "10.0.0.6"))
    }

    func testIPv4LargeSubnet() {
        let rule = FirewallRule(
            type: .ipRange(IPRangeRuleSpec(cidr: "10.0.0.0/8")),
            action: .allow,
            name: "Allow private 10.x"
        )
        matcher.add(rule: rule)

        XCTAssertNotNil(matcher.evaluate(ip: "10.255.255.255"))
        XCTAssertNil(matcher.evaluate(ip: "192.168.1.1"))
    }

    func testInvalidCIDRParsing() {
        let rule = FirewallRule(
            type: .ipRange(IPRangeRuleSpec(cidr: "invalid")),
            action: .block,
            name: "Invalid CIDR"
        )
        matcher.add(rule: rule)

        // Should not crash — just no match
        XCTAssertNil(matcher.evaluate(ip: "10.0.0.1"))
    }

    func testPriorityOrdering() {
        let lowRule = FirewallRule(
            type: .ipRange(IPRangeRuleSpec(cidr: "10.0.0.0/8")),
            action: .allow,
            priority: .low,
            name: "Allow 10.x"
        )
        let highRule = FirewallRule(
            type: .ipRange(IPRangeRuleSpec(cidr: "10.0.0.0/24")),
            action: .block,
            priority: .high,
            name: "Block 10.0.0.x"
        )
        matcher.add(rule: lowRule)
        matcher.add(rule: highRule)

        // High priority block should win for 10.0.0.x
        let result = matcher.evaluate(ip: "10.0.0.5")
        XCTAssertNotNil(result)
        XCTAssertEqual(result?.action, .block)

        // Low priority allow for 10.x (not in /24)
        let result2 = matcher.evaluate(ip: "10.1.0.5")
        XCTAssertNotNil(result2)
        XCTAssertEqual(result2?.action, .allow)
    }
}

// MARK: - Protocol Matcher Tests

final class ProtocolMatcherTests: XCTestCase {

    var matcher: ProtocolMatcherSync!

    override func setUp() {
        super.setUp()
        matcher = ProtocolMatcherSync()
    }

    func testPortSpecific() {
        let rule = FirewallRule(
            type: .protocolRule(ProtocolRuleSpec(
                protocolType: .tcp,
                ports: .specific(25),
                blockWebRTC: false
            )),
            action: .block,
            name: "Block SMTP"
        )
        matcher.add(rule: rule)

        let tcp25 = matcher.evaluate(port: 25, protocolType: .tcp, domain: nil)
        XCTAssertNotNil(tcp25)
        XCTAssertEqual(tcp25?.action, .block)

        let udp25 = matcher.evaluate(port: 25, protocolType: .udp, domain: nil)
        XCTAssertNil(udp25) // TCP only

        let tcp80 = matcher.evaluate(port: 80, protocolType: .tcp, domain: nil)
        XCTAssertNil(tcp80) // wrong port
    }

    func testPortRange() {
        let rule = FirewallRule(
            type: .protocolRule(ProtocolRuleSpec(
                protocolType: .both,
                ports: .range(1024, 65535),
                blockWebRTC: false
            )),
            action: .allow,
            name: "Allow high ports"
        )
        matcher.add(rule: rule)

        XCTAssertNotNil(matcher.evaluate(port: 1024, protocolType: .tcp, domain: nil))
        XCTAssertNotNil(matcher.evaluate(port: 65535, protocolType: .udp, domain: nil))
        XCTAssertNil(matcher.evaluate(port: 80, protocolType: .tcp, domain: nil))
        XCTAssertNil(matcher.evaluate(port: 1023, protocolType: .tcp, domain: nil))
    }

    func testWebRTCDetection() {
        let rule = FirewallRule(
            type: .protocolRule(ProtocolRuleSpec(
                protocolType: .both,
                ports: .all,
                blockWebRTC: true
            )),
            action: .block,
            name: "Block WebRTC"
        )
        matcher.add(rule: rule)

        // STUN port (3478 UDP)
        let stunResult = matcher.evaluate(port: 3478, protocolType: .udp, domain: "stun.l.google.com")
        XCTAssertNotNil(stunResult)
        XCTAssertEqual(stunResult?.action, .block)

        // Normal HTTPS should not be blocked
        let httpsResult = matcher.evaluate(port: 443, protocolType: .tcp, domain: "example.com")
        XCTAssertNil(httpsResult)

        // Google STUN domain
        let googleResult = matcher.evaluate(port: 19302, protocolType: .udp, domain: "stun1.l.google.com")
        XCTAssertNotNil(googleResult)
        XCTAssertEqual(googleResult?.action, .block)
    }
}

// MARK: - EasyList Parser Tests

final class EasyListParserTests: XCTestCase {

    func testBasicDomainBlocking() {
        let input = """
        ! Title: Test Filter
        [Adblock Plus 2.0]
        ||ads.example.com^
        ||tracker.net^
        ||malware.bad.org^
        """
        let rules = EasyListParser.parse(content: input)

        XCTAssertEqual(rules.count, 3)
        XCTAssertTrue(rules.allSatisfy { $0.action == .blockWithLogging })
        XCTAssertTrue(rules.allSatisfy { $0.origin == .preset })
        XCTAssertTrue(rules.contains { $0.name.contains("ads.example.com") })
        XCTAssertTrue(rules.contains { $0.name.contains("tracker.net") })
        XCTAssertTrue(rules.contains { $0.name.contains("malware.bad.org") })
    }

    func testExceptionRules() {
        let input = """
        ||example.com^
        @@||safe.example.com^
        """
        let rules = EasyListParser.parse(content: input)

        XCTAssertEqual(rules.count, 2)
        let blockRule = rules.first { $0.action.effectiveAction == .block }
        let allowRule = rules.first { $0.action.effectiveAction == .allow }
        XCTAssertNotNil(blockRule)
        XCTAssertNotNil(allowRule)
        XCTAssertEqual(allowRule?.priority, .high) // exceptions are high priority
    }

    func testCommentsAndMetadata() {
        let input = """
        ! Title: My Filter List
        ! Version: 1.0.0
        ! Homepage: https://example.com
        ! Expires: 7 days
        ! This is a comment
        ||ads.example.com^
        """
        let metadata = EasyListParser.extractMetadata(input)

        XCTAssertEqual(metadata.title, "My Filter List")
        XCTAssertEqual(metadata.version, "1.0.0")
        XCTAssertEqual(metadata.homepage, "https://example.com")
        XCTAssertEqual(metadata.expires, "7 days")

        let rules = EasyListParser.parse(content: input)
        XCTAssertEqual(rules.count, 1)
    }

    func testIPRules() {
        let input = """
        |185.220.101.0/24^
        """
        let rules = EasyListParser.parse(content: input)

        XCTAssertEqual(rules.count, 1)
        if case .ipRange(let spec) = rules.first?.type {
            XCTAssertEqual(spec.cidr, "185.220.101.0/24")
        } else {
            XCTFail("Expected IP range rule")
        }
    }

    func testOptionsStripping() {
        let input = """
        ||ads.example.com$third-party,script
        ||tracker.net$image,popup
        """
        let rules = EasyListParser.parse(content: input)

        XCTAssertEqual(rules.count, 2)
        // Options should be stripped, leaving clean domain
        XCTAssertTrue(rules[0].name.contains("ads.example.com"))
        XCTAssertFalse(rules[0].name.contains("$"))
    }

    func testEmptyAndBlankLines() {
        let input = """

        ||ads.example.com^


        ||tracker.net^

        """
        let rules = EasyListParser.parse(content: input)
        XCTAssertEqual(rules.count, 2)
    }

    func testCategoryParameter() {
        let input = "||ads.example.com^"
        let adRules = EasyListParser.parse(content: input, category: .ad)
        let trackerRules = EasyListParser.parse(content: input, category: .tracker)

        XCTAssertEqual(adRules.first?.category, .ad)
        XCTAssertEqual(trackerRules.first?.category, .tracker)
    }
}

// MARK: - Firewall Engine Core Tests

final class FirewallEngineCoreTests: XCTestCase {

    func testBasicEvaluation() async {
        let engine = FirewallEngineCore()
        await engine.addRule(FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "ads.example.com", matchType: .domainAndSubdomains)),
            action: .block,
            name: "Block ads"
        ))

        let context = DecisionContext(
            destinationIP: "1.2.3.4",
            destinationDomain: "ads.example.com",
            destinationPort: 443
        )

        let decision = await engine.evaluate(context)
        XCTAssertEqual(decision.action, .block)
        XCTAssertEqual(decision.ruleName, "Block ads")
    }

    func testDefaultAllow() async {
        let engine = FirewallEngineCore()

        let context = DecisionContext(
            destinationIP: "1.2.3.4",
            destinationDomain: "safe.example.com",
            destinationPort: 443
        )

        let decision = await engine.evaluate(context)
        XCTAssertEqual(decision.action, .allow)
    }

    func testPriorityConflictResolution() async {
        let engine = FirewallEngineCore()

        await engine.addRule(FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "example.com", matchType: .domainAndSubdomains)),
            action: .allow,
            priority: .low,
            name: "Allow all of example.com"
        ))

        await engine.addRule(FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "ads.example.com", matchType: .exact)),
            action: .block,
            priority: .high,
            name: "Block ads subdomain"
        ))

        // High priority block should win
        let context = DecisionContext(
            destinationIP: "1.2.3.4",
            destinationDomain: "ads.example.com",
            destinationPort: 443
        )
        let decision = await engine.evaluate(context)
        XCTAssertEqual(decision.action, .block)
        XCTAssertEqual(decision.ruleName, "Block ads subdomain")

        // Low priority allow for other subdomains
        let context2 = DecisionContext(
            destinationIP: "1.2.3.4",
            destinationDomain: "www.example.com",
            destinationPort: 443
        )
        let decision2 = await engine.evaluate(context2)
        XCTAssertEqual(decision2.action, .allow)
    }

    func testDisabledRulesNotEvaluated() async {
        let engine = FirewallEngineCore()

        var rule = FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "ads.example.com", matchType: .exact)),
            action: .block,
            name: "Block ads"
        )
        rule.enabledState = .disabled
        await engine.addRule(rule)

        let context = DecisionContext(
            destinationIP: "1.2.3.4",
            destinationDomain: "ads.example.com",
            destinationPort: 443
        )
        let decision = await engine.evaluate(context)
        XCTAssertEqual(decision.action, .allow) // default since rule is disabled
    }

    func testPresetLoading() async {
        let engine = FirewallEngineCore()
        await engine.loadPresets()

        let rules = await engine.getRules()
        XCTAssertTrue(rules.count > 0)

        // Ad blocking should be enabled by default
        let stats = await engine.stats
        XCTAssertTrue(stats.enabledRules > 0)
    }

    func testInMemoryPersistence() async throws {
        let store = InMemoryRuleStore()
        let rule = FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "test.example.com")),
            action: .block,
            name: "Test rule"
        )

        try await store.saveRule(rule, ruleSetId: nil)
        let fetched = try await store.fetchRules(ruleSetId: nil)

        XCTAssertEqual(fetched.count, 1)
        XCTAssertEqual(fetched.first?.name, "Test rule")
    }

    func testRuleSetManagement() async throws {
        let engine = FirewallEngineCore()
        let store = InMemoryRuleStore()

        let ruleSet = RuleSet(
            name: "Test Set",
            rules: [
                FirewallRule(
                    type: .domain(DomainRuleSpec(pattern: "blocked.com")),
                    action: .block,
                    name: "Block blocked.com"
                )
            ]
        )

        try await engine.addRuleSet(ruleSet)

        let context = DecisionContext(
            destinationIP: "1.2.3.4",
            destinationDomain: "blocked.com",
            destinationPort: 443
        )
        let decision = await engine.evaluate(context)
        XCTAssertEqual(decision.action, .block)

        // Disable set
        try await engine.disableRuleSet(id: ruleSet.id)
        let decision2 = await engine.evaluate(context)
        XCTAssertEqual(decision2.action, .allow)

        // Re-enable
        try await engine.enableRuleSet(id: ruleSet.id)
        let decision3 = await engine.evaluate(context)
        XCTAssertEqual(decision3.action, .block)
    }

    func testStats() async {
        let engine = FirewallEngineCore()
        await engine.addRule(FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "ads.com", matchType: .exact)),
            action: .block,
            name: "Block ads"
        ))

        let _ = await engine.evaluate(DecisionContext(
            destinationIP: "1.2.3.4", destinationDomain: "ads.com", destinationPort: 443
        ))
        let _ = await engine.evaluate(DecisionContext(
            destinationIP: "1.2.3.4", destinationDomain: "safe.com", destinationPort: 443
        ))

        let stats = await engine.stats
        XCTAssertEqual(stats.totalEvaluations, 2)
        XCTAssertEqual(stats.totalBlocked, 1)
        XCTAssertEqual(stats.totalAllowed, 1)
        XCTAssertEqual(stats.totalRules, 1)
        XCTAssertEqual(stats.enabledRules, 1)
    }

    func testMultiTypeEvaluation() async {
        let engine = FirewallEngineCore()

        // Domain rule
        await engine.addRule(FirewallRule(
            type: .domain(DomainRuleSpec(pattern: "ads.com", matchType: .exact)),
            action: .block,
            priority: .high,
            name: "Block ads.com"
        ))

        // IP rule
        await engine.addRule(FirewallRule(
            type: .ipRange(IPRangeRuleSpec(cidr: "10.0.0.0/8")),
            action: .allow,
            priority: .medium,
            name: "Allow private IPs"
        ))

        // Protocol rule
        await engine.addRule(FirewallRule(
            type: .protocolRule(ProtocolRuleSpec(protocolType: .tcp, ports: .specific(25), blockWebRTC: false)),
            action: .block,
            priority: .critical,
            name: "Block SMTP"
        ))

        // SMTP should be blocked (critical priority)
        let smtpContext = DecisionContext(
            destinationIP: "1.2.3.4",
            destinationDomain: "mail.example.com",
            destinationPort: 25,
            protocolType: .tcp
        )
        let smtpDecision = await engine.evaluate(smtpContext)
        XCTAssertEqual(smtpDecision.action, .block)

        // Ads should be blocked (high priority)
        let adsDecision = await engine.evaluate(DecisionContext(
            destinationIP: "1.2.3.4",
            destinationDomain: "ads.com",
            destinationPort: 443
        ))
        XCTAssertEqual(adsDecision.action, .block)

        // Private IP should be allowed (medium priority)
        let privateDecision = await engine.evaluate(DecisionContext(
            destinationIP: "10.0.0.1",
            destinationPort: 443
        ))
        XCTAssertEqual(privateDecision.action, .allow)
    }
}
