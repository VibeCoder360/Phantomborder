// RulePresets.swift — Phantomborder FirewallEngine
// Pre-built rule sets for ads, trackers, malware, and telemetry blocking.

import Foundation

/// Pre-built firewall rule sets.
public enum RulePresets: Sendable {

    // MARK: - Ad Blocking

    /// EasyList-compatible ad blocking rules.
    public static func adBlockRules() -> RuleSet {
        RuleSet(
            name: "Ad Blocker",
            description: "Block common advertising domains and networks",
            rules: adDomains.map { createDomainBlock($0, category: .ad, namePrefix: "Ad") },
            version: "2024.1.0",
            category: .ad,
            isEnabled: true,
            isBuiltIn: true
        )
    }

    // MARK: - Tracker Blocking

    public static func trackerBlockRules() -> RuleSet {
        RuleSet(
            name: "Tracker Blocker",
            description: "Block known tracking and analytics domains",
            rules: trackerDomains.map { createDomainBlock($0, category: .tracker, namePrefix: "Tracker") },
            version: "2024.1.0",
            category: .tracker,
            isEnabled: true,
            isBuiltIn: true
        )
    }

    // MARK: - Malware Blocking

    public static func malwareBlockRules() -> RuleSet {
        RuleSet(
            name: "Malware Blocker",
            description: "Block known malware command-and-control domains and IPs",
            rules: {
                var rules = malwareDomains.map { createDomainBlock($0, category: .malware, namePrefix: "Malware") }
                rules.append(contentsOf: malwareIPs.map { createIPBlock($0, category: .malware, namePrefix: "Malware") })
                return rules
            }(),
            version: "2024.1.0",
            category: .malware,
            isEnabled: true,
            isBuiltIn: true
        )
    }

    // MARK: - Telemetry Blocking

    public static func telemetryBlockRules() -> RuleSet {
        RuleSet(
            name: "Telemetry Blocker",
            description: "Block common telemetry and data collection endpoints",
            rules: telemetryDomains.map { createDomainBlock($0, category: .telemetry, namePrefix: "Telemetry") },
            version: "2024.1.0",
            category: .telemetry,
            isEnabled: false, // disabled by default — opt-in
            isBuiltIn: true
        )
    }

    // MARK: - Privacy Protection (WebRTC)

    public static func privacyRules() -> RuleSet {
        RuleSet(
            name: "Privacy Protection",
            description: "WebRTC leak prevention and fingerprint blocking",
            rules: [
                FirewallRule(
                    type: .protocolRule(ProtocolRuleSpec(
                        protocolType: .both,
                        ports: .all,
                        blockWebRTC: true
                    )),
                    action: .blockWithLogging,
                    priority: .high,
                    category: .privacy,
                    name: "Block WebRTC",
                    description: "Prevent WebRTC STUN/TURN connections to prevent IP leaks",
                    origin: .preset
                ),
            ],
            version: "2024.1.0",
            category: .privacy,
            isEnabled: false, // disabled by default
            isBuiltIn: true
        )
    }

    /// All built-in preset rule sets.
    public static var allPresets: [RuleSet] {
        [
            adBlockRules(),
            trackerBlockRules(),
            malwareBlockRules(),
            telemetryBlockRules(),
            privacyRules(),
        ]
    }

    // MARK: - Helpers

    private static func createDomainBlock(_ domain: String, category: RuleCategory, namePrefix: String) -> FirewallRule {
        FirewallRule(
            type: .domain(DomainRuleSpec(pattern: domain, matchType: .domainAndSubdomains)),
            action: .blockWithLogging,
            priority: category == .malware ? .critical : .medium,
            category: category,
            name: "\(namePrefix): \(domain)",
            origin: .preset
        )
    }

    private static func createIPBlock(_ cidr: String, category: RuleCategory, namePrefix: String) -> FirewallRule {
        FirewallRule(
            type: .ipRange(IPRangeRuleSpec(cidr: cidr)),
            action: .blockWithLogging,
            priority: .critical,
            category: category,
            name: "\(namePrefix) IP: \(cidr)",
            origin: .preset
        )
    }

    // MARK: - Domain Lists

    /// Common advertising domains.
    private static let adDomains: [String] = [
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "google-analytics.com",
        "googletagmanager.com",
        "adnxs.com",
        "adsrvr.org",
        "amazon-adsystem.com",
        "advertising.amazon.com",
        "adroll.com",
        "adsymptotic.com",
        "advertising.com",
        "adbrite.com",
        "adform.net",
        "ads.yahoo.com",
        "ads.linkedin.com",
        "facebook.com/tr",
        "connect.facebook.net",
        "scorecardresearch.com",
        "quantserve.com",
        "moatads.com",
        "taboola.com",
        "outbrain.com",
        "criteo.com",
        "mediavine.com",
        "pubmatic.com",
        "openx.net",
        "rubiconproject.com",
        "indexww.com",
        "contextweb.com",
        "bidswitch.net",
        "lijit.com",
        "media.net",
        "chitika.com",
        "infolinks.com",
        "popads.net",
        "popcash.net",
        "propellerads.com",
        "revcontent.com",
        "mgid.com",
        "adsterra.com",
        "hilltopads.net",
        "clickadu.com",
        "popadscdn.net",
    ]

    /// Known tracking and analytics domains.
    private static let trackerDomains: [String] = [
        "hotjar.com",
        "fullstory.com",
        "crazyegg.com",
        "mixpanel.com",
        "segment.io",
        "segment.com",
        "amplitude.com",
        "heap.io",
        "sentry.io",
        "bugsnag.com",
        "rollbar.com",
        "newrelic.com",
        "datadoghq.com",
        "dynatrace.com",
        "splunkd.com",
        "mouseflow.com",
        "clarity.ms",
        "smartlook.com",
        "logrocket.com",
        "posthog.com",
        "hs-analytics.net",
        "marketo.com",
        "pardot.com",
        "eloqua.com",
        "salesforce.com",
        "hubspot.com",
        "pardot.com",
        "klaviyo.com",
        "convertkit.com",
        "mailchimp.com",
        "customer.io",
        "intercom.io",
        "drift.com",
        "crisp.chat",
        "zendesk.com",
        "freshdesk.com",
        "helpscout.com",
    ]

    /// Known malware C2 domains.
    private static let malwareDomains: [String] = [
        "malware-dist.example.net",
        "c2-server.badactor.org",
    ]

    /// Known malicious IP ranges.
    private static let malwareIPs: [String] = [
        // Example — in production, these come from threat intel feeds
        // "185.220.101.0/24",
        // "91.219.236.0/24",
    ]

    /// Common telemetry endpoints.
    private static let telemetryDomains: [String] = [
        "telemetry.apple.com",        // Apple — user may want this
        "swscan.apple.com",
        "mesu.apple.com",
        "gdmf.apple.com",
        "xp.apple.com",
        "s.apple.com",
        "captive.apple.com",
        "safebrowsing.googleapis.com", // Google Safe Browsing
        "clients2.google.com",
        "clientservices.googleapis.com",
        "update.googleapis.com",
        "redirector.gvt1.com",
        "services.mozilla.com",
        "shavar.services.mozilla.com",
        "tiles.services.mozilla.com",
        "telemetry.mozilla.org",
        "crash-reports.mozilla.org",
    ]
}
