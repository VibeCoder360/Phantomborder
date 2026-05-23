import Foundation
import Network

@available(macOS 15.0, *)
public struct TunnelConfig: Sendable, Codable {
    /// Relay server endpoints (tried in order until one connects)
    public var relayEndpoints: [String]

    /// TLS settings
    public var tlsUseCertificatePinning: Bool
    public var tlsPinnedCertificates: [String] // SHA-256 fingerprints

    /// Keepalive interval in seconds
    public var keepaliveInterval: TimeInterval

    /// Maximum reconnection attempts before giving up
    public var maxReconnectionAttempts: Int

    /// Connection timeout in seconds
    public var connectionTimeout: TimeInterval

    /// Maximum backoff delay in seconds
    public var maxBackoffDelay: TimeInterval

    /// MTU size for the tunnel
    public var mtu: Int

    /// Enable DNS-over-TLS for tunnel traffic
    public var enableDNSOverTLS: Bool

    /// Custom DNS server to use while tunnel is active
    public var dnsServer: String?

    // MARK: - Persistence

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(relayEndpoints, forKey: .relayEndpoints)
        try container.encode(tlsUseCertificatePinning, forKey: .tlsUseCertificatePinning)
        try container.encode(tlsPinnedCertificates, forKey: .tlsPinnedCertificates)
        try container.encode(keepaliveInterval, forKey: .keepaliveInterval)
        try container.encode(maxReconnectionAttempts, forKey: .maxReconnectionAttempts)
        try container.encode(connectionTimeout, forKey: .connectionTimeout)
        try container.encode(maxBackoffDelay, forKey: .maxBackoffDelay)
        try container.encode(mtu, forKey: .mtu)
        try container.encode(enableDNSOverTLS, forKey: .enableDNSOverTLS)
        try container.encode(dnsServer, forKey: .dnsServer)
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        relayEndpoints = try container.decode([String].self, forKey: .relayEndpoints)
        tlsUseCertificatePinning = try container.decodeIfPresent(Bool.self, forKey: .tlsUseCertificatePinning) ?? true
        tlsPinnedCertificates = try container.decodeIfPresent([String].self, forKey: .tlsPinnedCertificates) ?? []
        keepaliveInterval = try container.decodeIfPresent(TimeInterval.self, forKey: .keepaliveInterval) ?? 15.0
        maxReconnectionAttempts = try container.decodeIfPresent(Int.self, forKey: .maxReconnectionAttempts) ?? 10
        connectionTimeout = try container.decodeIfPresent(TimeInterval.self, forKey: .connectionTimeout) ?? 30.0
        maxBackoffDelay = try container.decodeIfPresent(TimeInterval.self, forKey: .maxBackoffDelay) ?? 60.0
        mtu = try container.decodeIfPresent(Int.self, forKey: .mtu) ?? 1420
        enableDNSOverTLS = try container.decodeIfPresent(Bool.self, forKey: .enableDNSOverTLS) ?? true
        dnsServer = try container.decodeIfPresent(String.self, forKey: .dnsServer) ?? nil
    }

    // MARK: - Initialization

    public init(
        relayEndpoints: [String] = [],
        tlsUseCertificatePinning: Bool = true,
        tlsPinnedCertificates: [String] = [],
        keepaliveInterval: TimeInterval = 15.0,
        maxReconnectionAttempts: Int = 10,
        connectionTimeout: TimeInterval = 30.0,
        maxBackoffDelay: TimeInterval = 60.0,
        mtu: Int = 1420,
        enableDNSOverTLS: Bool = true,
        dnsServer: String? = nil
    ) {
        self.relayEndpoints = relayEndpoints
        self.tlsUseCertificatePinning = tlsUseCertificatePinning
        self.tlsPinnedCertificates = tlsPinnedCertificates
        self.keepaliveInterval = keepaliveInterval
        self.maxReconnectionAttempts = maxReconnectionAttempts
        self.connectionTimeout = connectionTimeout
        self.maxBackoffDelay = maxBackoffDelay
        self.mtu = mtu
        self.enableDNSOverTLS = enableDNSOverTLS
        self.dnsServer = dnsServer
    }

    // MARK: - Default Configurations

    /// Standard configuration with sensible defaults
    static let `default` = TunnelConfig(
        relayEndpoints: [
            "relay.phantomborder.local:443",
            "relay2.phantomborder.local:443"
        ],
        keepaliveInterval: 15.0,
        maxReconnectionAttempts: 10,
        connectionTimeout: 30.0
    )

    /// High-security configuration: aggressive keepalive, strict TLS
    static let highSecurity = TunnelConfig(
        relayEndpoints: [
            "relay.phantomborder.local:443"
        ],
        tlsUseCertificatePinning: true,
        keepaliveInterval: 5.0,
        maxReconnectionAttempts: 5,
        connectionTimeout: 10.0,
        maxBackoffDelay: 30.0,
        enableDNSOverTLS: true,
        dnsServer: "1.1.1.1"
    )

    /// Development/debug configuration: relaxed timeouts, single endpoint
    static let development = TunnelConfig(
        relayEndpoints: [
            "localhost:8443"
        ],
        tlsUseCertificatePinning: false,
        keepaliveInterval: 30.0,
        maxReconnectionAttempts: 3,
        connectionTimeout: 60.0,
        maxBackoffDelay: 10.0,
        enableDNSOverTLS: false
    )

    // MARK: - Endpoint Resolution

    /// Parse relay endpoint strings into NWEndpoints
    public func resolvedEndpoints() -> [NWEndpoint] {
        relayEndpoints.compactMap { string in
            // Parse "host:port" format
            let parts = string.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { return nil }
            let host = String(parts[0])
            guard let port = UInt16(String(parts[1])) else { return nil }

            // Try as IPv4
            if let addr = IPv4Address(host) {
                return NWEndpoint.hostPort(host: NWEndpoint.Host.ipv4(addr), port: NWEndpoint.Port(rawValue: port)!)
            }
            // Try as IPv6
            if let addr = IPv6Address(host) {
                return NWEndpoint.hostPort(host: NWEndpoint.Host.ipv6(addr), port: NWEndpoint.Port(rawValue: port)!)
            }
            // Use as hostname
            return NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!)
        }
    }

    // MARK: - Coding Keys

    public enum CodingKeys: String, CodingKey {
        case relayEndpoints
        case tlsUseCertificatePinning
        case tlsPinnedCertificates
        case keepaliveInterval
        case maxReconnectionAttempts
        case connectionTimeout
        case maxBackoffDelay
        case mtu
        case enableDNSOverTLS
        case dnsServer
    }
}
