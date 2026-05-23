// CoreProxy — Shared protocols and types used across modules
import Foundation
import Network

// MARK: - Proxy Types

/// Supported proxy protocols
public enum ProxyProtocol: String, Codable, Sendable {
    case socks5 = "socks5"
    case http = "http"
    case https = "https"
}

/// A proxy endpoint configuration
public struct ProxyEndpoint: Codable, Identifiable, Sendable, Hashable {
    public let id: UUID
    public let address: String       // IP or hostname
    public let port: UInt16
    public let protocol: ProxyProtocol
    public let username: String?
    public let password: String?

    /// Optional weight for weighted load balancing (1-100)
    public var weight: Int

    /// Optional geographic tag for region-based routing
    public var region: String?

    public init(
        id: UUID = UUID(),
        address: String,
        port: UInt16,
        protocol: ProxyProtocol,
        username: String? = nil,
        password: String? = nil,
        weight: Int = 50,
        region: String? = nil
    ) {
        self.id = id
        self.address = address
        self.port = port
        self.protocol = `protocol`
        self.username = username
        self.password = password
        self.weight = weight
        self.region = region
    }

    /// Full endpoint string for logging (passwords redacted)
    public var description: String {
        var base = "\(protocol.rawValue)://"
        if let user = username { base += "\(user):***@" }
        base += "\(address):\(port)"
        if let region { base += " [\(region)]" }
        return base
    }
}

/// Rotation strategy determines when proxy endpoints cycle
public enum RotationStrategy: String, Codable, Sendable {
    /// Switch proxy every N requests
    case perRequest
    /// Switch proxy after N requests on current endpoint
    case perNRequests
    /// Switch proxy on a fixed timer interval (seconds)
    case timed
    /// New proxy for each session (tunnel connect/disconnect cycle)
    case perSession
}

/// Rotation configuration
public struct ProxyRotationConfig: Codable, Sendable {
    public var strategy: RotationStrategy
    /// For `perNRequests`: number of requests before rotation
    public var requestThreshold: Int
    /// For `timed`: seconds between rotations
    public var intervalSeconds: TimeInterval
    /// Whether to shuffle endpoint order each cycle
    public var shuffleEndpoints: Bool
    /// Whether to avoid reusing the most recent endpoint
    public var avoidLastUsed: Bool

    public init(
        strategy: RotationStrategy = .perSession,
        requestThreshold: Int = 50,
        intervalSeconds: TimeInterval = 300,
        shuffleEndpoints: Bool = true,
        avoidLastUsed: Bool = true
    ) {
        self.strategy = strategy
        self.requestThreshold = requestThreshold
        self.intervalSeconds = intervalSeconds
        self.shuffleEndpoints = shuffleEndpoints
        self.avoidLastUsed = avoidLastUsed
    }
}

// MARK: - DNS Types

/// DNS-over-HTTPS / DNS-over-TLS resolver configuration
public enum DNSResolverType: String, Codable, Sendable {
    case doh    // DNS-over-HTTPS (RFC 8484)
    case dot    // DNS-over-TLS (RFC 7858)
}

/// A DoH/DoT resolver endpoint
public struct DNSResolver: Codable, Identifiable, Sendable, Hashable {
    public let id: UUID
    public let type: DNSResolverType
    public let hostname: String
    public let port: UInt16
    /// For DoH: the URL path (e.g., "/dns-query")
    public let path: String?
    /// Bootstrap IP to avoid DNS loop when resolving the resolver's hostname
    public let bootstrapIP: String?

    public init(
        id: UUID = UUID(),
        type: DNSResolverType,
        hostname: String,
        port: UInt16,
        path: String? = nil,
        bootstrapIP: String? = nil
    ) {
        self.id = id
        self.type = type
        self.hostname = hostname
        self.port = port
        self.path = path
        self.bootstrapIP = bootstrapIP
    }

    /// Built-in resolvers
    public static let cloudflare = DNSResolver(
        type: .doh, hostname: "cloudflare-dns.com", port: 443,
        path: "/dns-query", bootstrapIP: "1.1.1.1"
    )
    public static let quad9 = DNSResolver(
        type: .doh, hostname: "dns.quad9.net", port: 443,
        path: "/dns-query", bootstrapIP: "9.9.9.9"
    )
    public static let google = DNSResolver(
        type: .doh, hostname: "dns.google", port: 443,
        path: "/resolve", bootstrapIP: "8.8.8.8"
    )
    public static let quad9Dot = DNSResolver(
        type: .dot, hostname: "dns.quad9.net", port: 853,
        bootstrapIP: "9.9.9.9"
    )
}

// MARK: - Header Scrubbing Types

/// HTTP headers that should be stripped or rewritten
public struct HeaderScrubRule: Codable, Identifiable, Sendable {
    public let id: UUID
    public let headerName: String
    public let action: HeaderAction

    public init(id: UUID = UUID(), headerName: String, action: HeaderAction) {
        self.id = id
        self.headerName = headerName
        self.action = action
    }
}

public enum HeaderAction: String, Codable, Sendable {
    case strip          // Remove entirely
    case replace        // Replace with custom value
    case randomize      // Generate a random value each time
}

/// Built-in header scrub rules
public let defaultHeaderScrubRules: [HeaderScrubRule] = [
    HeaderScrubRule(headerName: "X-Forwarded-For", action: .strip),
    HeaderScrubRule(headerName: "X-Forwarded-Host", action: .strip),
    HeaderScrubRule(headerName: "X-Forwarded-Proto", action: .strip),
    HeaderScrubRule(headerName: "X-Real-IP", action: .strip),
    HeaderScrubRule(headerName: "Via", action: .strip),
    HeaderScrubRule(headerName: "Forwarded", action: .strip),
    HeaderScrubRule(headerName: "User-Agent", action: .replace),
    HeaderScrubRule(headerName: "Accept-Language", action: .randomize),
    HeaderScrubRule(headerName: "X-Client-IP", action: .strip),
    HeaderScrubRule(headerName: "True-Client-IP", action: .strip),
    HeaderScrubRule(headerName: "CF-Connecting-IP", action: .strip),
]

// MARK: - WebRTC Leak Prevention

/// Domains and ports used by WebRTC for STUN/TURN that should be blocked
public struct WebRTCBlockRule: Codable, Sendable, Hashable {
    public let domain: String
    public let port: UInt16?

    public init(domain: String, port: UInt16? = nil) {
        self.domain = domain
        self.port = port
    }
}

/// Built-in STUN/TURN domains to block
public let defaultWebRTCBlockRules: [WebRTCBlockRule] = [
    WebRTCBlockRule(domain: "stun.l.google.com", port: 19302),
    WebRTCBlockRule(domain: "stun1.l.google.com", port: 19302),
    WebRTCBlockRule(domain: "stun2.l.google.com", port: 19302),
    WebRTCBlockRule(domain: "stun3.l.google.com", port: 19302),
    WebRTCBlockRule(domain: "stun4.l.google.com", port: 19302),
    WebRTCBlockRule(domain: "stun.stunprotocol.org", port: 3478),
    WebRTCBlockRule(domain: "stun.voip.eutelia.it", port: 3478),
    WebRTCBlockRule(domain: "stun.ekiga.net", port: 3478),
    // Block all STUN/TURN by default port ranges
    WebRTCBlockRule(domain: "*", port: 3478),
    WebRTCBlockRule(domain: "*", port: 3479),
    WebRTCBlockRule(domain: "*", port: 5349),
    WebRTCBlockRule(domain: "*", port: 5350),
    // Block TURN TCP/TLS ports
    WebRTCBlockRule(domain: "*", port: 443),  // TURN over TLS
]

// MARK: - TLS Fingerprint Types

/// Named elliptic curves for TLS key exchange
public enum TLSNamedGroup: String, Codable, Sendable, CaseIterable {
    case x25519 = "x25519"
    case secp256r1 = "secp256r1"
    case secp384r1 = "secp384r1"
    case secp521r1 = "secp521r1"
    case x448 = "x448"
    case ffdhe2048 = "ffdhe2048"
    case ffdhe3072 = "ffdhe3072"
    case ffdhe4096 = "ffdhe4096"
    case ffdhe6144 = "ffdhe6144"
    case ffdhe8192 = "ffdhe8192"
}

/// TLS extension types that can be included/excluded
public enum TLSExtension: String, Codable, Sendable, CaseIterable {
    case serverName = "server_name"
    case maxFragmentLength = "max_fragment_length"
    case supportedGroups = "supported_groups"
    case signatureAlgorithms = "signature_algorithms"
    case signatureAlgorithmsCert = "signature_algorithms_cert"
    case statusRequest = "status_request"
    case supportedVersions = "supported_versions"
    case pskKeyExchangeModes = "psk_key_exchange_modes"
    case keyShare = "key_share"
    case preSharedKey = "pre_shared_key"
    case earlyData = "early_data"
    case supportedPointFormats = "supported_point_formats"
    case applicationLayerProtocolNegotiation = "application_layer_protocol_negotiation"
    case compressCertificate = "compress_certificate"
    case recordSizeLimit = "record_size_limit"
    case padding = "padding"
    case extendedMasterSecret = "extended_master_secret"
    case sessionTicket = "session_ticket"
    case renegotiationInfo = "renegotiation_info"
    case encryptThenMac = "encrypt_then_mac"
}

/// A complete TLS fingerprint profile (JA3/JA4 spoofing)
public struct TLSFingerprintProfile: Codable, Identifiable, Sendable {
    public let id: UUID
    /// Human-readable name (e.g., "Chrome 120 macOS")
    public let name: String
    /// TLS version (e.g., "TLSv1.3", "TLSv1.2")
    public let tlsVersion: String
    /// Ordered list of cipher suites (SHA-256 hashes for JA3)
    public let cipherSuites: [String]
    /// Ordered list of TLS extensions
    public let extensions: [TLSExtension]
    /// Ordered list of elliptic curves
    public let namedGroups: [TLSNamedGroup]
    /// Ordered list of signature algorithms
    public let signatureAlgorithms: [String]
    /// ALPN protocols
    public let alpnProtocols: [String]
    /// Whether to enable Encrypted Client Hello (ECH)
    public let enableECH: Bool
    /// Whether to include GREASE values (random-looking values real browsers use)
    public let includeGREASE: Bool
    /// Maximum TLS record size
    public let recordSizeLimit: Int?

    public init(
        id: UUID = UUID(),
        name: String,
        tlsVersion: String = "TLSv1.3",
        cipherSuites: [String],
        extensions: [TLSExtension],
        namedGroups: [TLSNamedGroup],
        signatureAlgorithms: [String],
        alpnProtocols: [String],
        enableECH: Bool = false,
        includeGREASE: Bool = true,
        recordSizeLimit: Int? = nil
    ) {
        self.id = id
        self.name = name
        self.tlsVersion = tlsVersion
        self.cipherSuites = cipherSuites
        self.extensions = extensions
        self.namedGroups = namedGroups
        self.signatureAlgorithms = signatureAlgorithms
        self.alpnProtocols = alpnProtocols
        self.enableECH = enableECH
        self.includeGREASE = includeGREASE
        self.recordSizeLimit = recordSizeLimit
    }
}

// MARK: - Identity Profile (Combined)

/// A complete identity profile combining all rotation dimensions
public struct IdentityProfile: Codable, Identifiable, Sendable {
    public let id: UUID
    /// Human-readable label
    public let name: String
    /// TLS fingerprint to use
    public var tlsProfile: TLSFingerprintProfile
    /// Preferred DNS resolver (nil = use default)
    public var preferredDNS: UUID?
    /// HTTP User-Agent replacement (nil = use default rotation pool)
    public var userAgent: String?
    /// Accept-Language to present
    public var acceptLanguage: String?
    /// Whether WebRTC leak prevention is active
    public var blockWebRTC: Bool
    /// Whether to scrub headers
    public var scrubHeaders: Bool
    /// Custom header scrub rules (in addition to defaults)
    public var customHeaderRules: [HeaderScrubRule]

    public init(
        id: UUID = UUID(),
        name: String,
        tlsProfile: TLSFingerprintProfile,
        preferredDNS: UUID? = nil,
        userAgent: String? = nil,
        acceptLanguage: String? = nil,
        blockWebRTC: Bool = true,
        scrubHeaders: Bool = true,
        customHeaderRules: [HeaderScrubRule] = []
    ) {
        self.id = id
        self.name = name
        self.tlsProfile = tlsProfile
        self.preferredDNS = preferredDNS
        self.userAgent = userAgent
        self.acceptLanguage = acceptLanguage
        self.blockWebRTC = blockWebRTC
        self.scrubHeaders = scrubHeaders
        self.customHeaderRules = customHeaderRules
    }
}

// MARK: - Rotation Event

/// Event emitted when identity rotates
public struct RotationEvent: Sendable {
    public let timestamp: Date
    public let trigger: RotationTrigger
    public let previousProxyID: UUID?
    public let newProxyID: UUID?
    public let previousTLSProfileID: UUID?
    public let newTLSProfileID: UUID?
    public let previousDNSResolverID: UUID?
    public let newDNSResolverID: UUID?

    public enum RotationTrigger: String, Sendable {
        case perRequest
        case requestThreshold
        case timer
        case sessionStart
        case manual
        case failover
    }

    public init(
        timestamp: Date = Date(),
        trigger: RotationTrigger,
        previousProxyID: UUID? = nil,
        newProxyID: UUID? = nil,
        previousTLSProfileID: UUID? = nil,
        newTLSProfileID: UUID? = nil,
        previousDNSResolverID: UUID? = nil,
        newDNSResolverID: UUID? = nil
    ) {
        self.timestamp = timestamp
        self.trigger = trigger
        self.previousProxyID = previousProxyID
        self.newProxyID = newProxyID
        self.previousTLSProfileID = previousTLSProfileID
        self.newTLSProfileID = newTLSProfileID
        self.previousDNSResolverID = previousDNSResolverID
        self.newDNSResolverID = newDNSResolverID
    }
}
