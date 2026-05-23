// FirewallPresets.swift — Phantomborder FirewallEngine
// Pre-built rule sets for common blocking scenarios.
//
// SPDX-License-Identifier: MIT

import Foundation

// MARK: - FirewallPreset

/// Pre-built rule sets that can be loaded into FirewallEngine.
public enum FirewallPreset: String, Sendable, CaseIterable {
    case ads
    case trackers
    case malware
    case telemetry
    case webRTCBlock
    case dnsLeakPrevention
}

extension FirewallPreset {
    /// Rules for this preset.
    public var rules: [FirewallRule] {
        switch self {
        case .ads:
            return [
                FirewallRule(name: "Block DoubleClick", action: .block, matchType: .domain, pattern: "doubleclick.net"),
                FirewallRule(name: "Block Google Ads", action: .block, matchType: .domain, pattern: "googlesyndication.com"),
                FirewallRule(name: "Block AdSense", action: .block, matchType: .domain, pattern: "googleadservices.com"),
                FirewallRule(name: "Block Facebook Ads", action: .block, matchType: .domain, pattern: "facebook.com/tr"),
                FirewallRule(name: "Block Amazon Ads", action: .block, matchType: .domain, pattern: "amazon-adsystem.com"),
            ]
        case .trackers:
            return [
                FirewallRule(name: "Block Google Analytics", action: .block, matchType: .domain, pattern: "google-analytics.com"),
                FirewallRule(name: "Block Mixpanel", action: .block, matchType: .domain, pattern: "mixpanel.com"),
                FirewallRule(name: "Block Segment", action: .block, matchType: .domain, pattern: "segment.io"),
                FirewallRule(name: "Block Amplitude", action: .block, matchType: .domain, pattern: "amplitude.com"),
                FirewallRule(name: "Block Hotjar", action: .block, matchType: .domain, pattern: "hotjar.com"),
            ]
        case .malware:
            return [
                FirewallRule(name: "Block known malware C2", action: .block, matchType: .domain, pattern: "malware-dist.example.com"),
            ]
        case .telemetry:
            return [
                FirewallRule(name: "Block telemetry via port 443", action: .block, matchType: .domain, pattern: "telemetry"),
            ]
        case .webRTCBlock:
            return [
                FirewallRule(name: "Block WebRTC STUN", action: .block, matchType: .port, pattern: "3478"),
                FirewallRule(name: "Block WebRTC STUN-TLS", action: .block, matchType: .port, pattern: "5349"),
                FirewallRule(name: "Block WebRTC TURN", action: .block, matchType: .domainRegex, pattern: "stun\\..*\\.com"),
                FirewallRule(name: "Block WebRTC TURN TCP", action: .block, matchType: .port, pattern: "443"),
            ]
        case .dnsLeakPrevention:
            return [
                FirewallRule(name: "Force DNS through tunnel", action: .allow, matchType: .protocol, pattern: "DNS"),
                FirewallRule(name: "Block port 53 direct", action: .block, matchType: .port, pattern: "53"),
            ]
        }
    }
}
