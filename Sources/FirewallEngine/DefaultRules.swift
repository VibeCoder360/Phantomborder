import Foundation

public enum DefaultRules {
    /// Sensible defaults: block telemetry/tracking, tunnel external traffic, allow local.
    static let `default`: [FirewallRule] = [
        // 1. Always allow loopback
        FirewallRule(
            name: "Allow Loopback",
            action: .allow,
            remoteHost: "127.0.0.1",
            priority: 10
        ),
        FirewallRule(
            name: "Allow Loopback IPv6",
            action: .allow,
            remoteHost: "::1",
            priority: 11
        ),
        FirewallRule(
            name: "Allow Localhost",
            action: .allow,
            remoteHost: "localhost",
            priority: 12
        ),

        // 2. Block known tracking / telemetry domains
        FirewallRule(
            name: "Block Telemetry — Google Analytics",
            action: .block,
            remoteHost: "*.google-analytics.com",
            priority: 20
        ),
        FirewallRule(
            name: "Block Telemetry — DoubleClick",
            action: .block,
            remoteHost: "*.doubleclick.net",
            priority: 21
        ),
        FirewallRule(
            name: "Block Telemetry — Facebook Pixel",
            action: .block,
            remoteHost: "*.facebook.com",
            remotePort: 443,
            priority: 22
        ),
        FirewallRule(
            name: "Block Telemetry — Apple iCloud Analytics",
            action: .block,
            remoteHost: "*.icloud.com",
            remotePort: 443,
            priority: 23
        ),

        // 3. Allow direct access to local network
        FirewallRule(
            name: "Allow Local Network",
            action: .direct,
            remoteHost: "192.168.0.0/16",
            priority: 30
        ),
        FirewallRule(
            name: "Allow Link-Local",
            action: .direct,
            remoteHost: "169.254.0.0/16",
            priority: 31
        ),

        // 4. Tunnel all remaining external traffic
        FirewallRule(
            name: "Tunnel External Traffic",
            action: .tunnel,
            remoteHost: "*",
            priority: 1000
        ),
    ]

    /// Strict mode: block everything except explicitly allowed rules.
    static let strict: [FirewallRule] = [
        FirewallRule(
            name: "Allow Loopback",
            action: .allow,
            remoteHost: "127.0.0.1",
            priority: 10
        ),
        FirewallRule(
            name: "Allow Localhost",
            action: .allow,
            remoteHost: "localhost",
            priority: 11
        ),
        FirewallRule(
            name: "Allow DNS (TCP)",
            action: .allow,
            protocolType: .tcp,
            remotePort: 53,
            priority: 50
        ),
        FirewallRule(
            name: "Allow DNS (UDP)",
            action: .allow,
            protocolType: .udp,
            remotePort: 53,
            priority: 51
        ),
        // Everything else is blocked by default (no catch-all rule)
    ]

    /// Passthrough / debugging mode: allow everything.
    static let passthrough: [FirewallRule] = [
        FirewallRule(
            name: "Allow All",
            action: .allow,
            remoteHost: "*",
            priority: 9999
        ),
    ]
}
