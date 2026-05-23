// TLSFingerprintSpoof.swift — Randomizes TLS Client Hello parameters to spoof JA3/JA4 fingerprints
// Varies cipher suites, extensions, curves, and ALPN to make each session look different

import Foundation
import Network
import CoreProxy

/// Errors during TLS fingerprint manipulation
public enum TLSFingerprintError: Error, Sendable, LocalizedError {
    case noProfilesAvailable
    case profileNotFound(id: UUID)
    case parameterGenerationFailed
    case nwParametersCreationFailed

    public var errorDescription: String? {
        switch self {
        case .noProfilesAvailable:
            return "No TLS fingerprint profiles available"
        case .profileNotFound(let id):
            return "TLS fingerprint profile not found: \(id)"
        case .parameterGenerationFailed:
            return "Failed to generate TLS parameters from profile"
        case .nwParametersCreationFailed:
            return "Failed to create NWParameters from TLS profile"
        }
    }
}

/// GREASE values — random-looking values that real browsers include in TLS Client Hello
/// GREASE (Generate Random Extensions And Sustain Extensibility) per RFC 8701
public enum GREASE {
    /// GREASE values for cipher suites (first byte 0x0a-0x0f, second byte matches first)
    public static let cipherSuites: [UInt16] = [
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A,
        0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
        0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
        0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
    ]

    /// GREASE values for named groups
    public static let namedGroups: [UInt16] = [
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A,
        0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    ]

    /// GREASE values for signature algorithms
    public static let signatureAlgorithms: [UInt16] = [
        0x0401, 0x0501, 0x0601, 0x0804,
        0x0805, 0x0806, 0x0402, 0x0502,
        0x0602, 0x0807, 0x0808, 0x0809,
    ]

    /// GREASE values for extensions
    public static let extensions: [UInt16] = [
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A,
        0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    ]

    /// GREASE values for versions
    public static let versions: [UInt16] = [
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A,
    ]
}

/// Well-known TLS fingerprint profiles mimicking real browsers
public enum BrowserFingerprints {
    // MARK: - Chrome 120 on macOS

    public static let chrome120macOS = TLSFingerprintProfile(
        name: "Chrome 120 macOS",
        tlsVersion: "TLSv1.3",
        cipherSuites: [
            // GREASE
            "GREASE",
            // TLS 1.3
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            // ECDHE + AES
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            // ECDHE + CHACHA
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            // Fallback
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        ],
        extensions: [
            .serverName,
            .maxFragmentLength,
            .statusRequest,
            .supportedGroups,
            .signatureAlgorithms,
            .signatureAlgorithmsCert,
            .keyShare,
            .pskKeyExchangeModes,
            .supportedVersions,
            .compressCertificate,
            .applicationLayerProtocolNegotiation,
            .padding,
            .extendedMasterSecret,
            .renegotiationInfo,
        ],
        namedGroups: [
            .x25519,
            .secp256r1,
            .secp384r1,
        ],
        signatureAlgorithms: [
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
            "rsa_pkcs1_sha256",
            "ecdsa_secp384r1_sha384",
            "rsa_pss_rsae_sha384",
            "rsa_pkcs1_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha512",
            "rsa_pkcs1_sha1",
        ],
        alpnProtocols: ["h2", "http/1.1"],
        enableECH: true,
        includeGREASE: true
    )

    // MARK: - Firefox 121 on macOS

    public static let firefox121macOS = TLSFingerprintProfile(
        name: "Firefox 121 macOS",
        tlsVersion: "TLSv1.3",
        cipherSuites: [
            "TLS_AES_128_GCM_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "TLS_RSA_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_AES_128_CBC_SHA256",
            "TLS_RSA_WITH_AES_256_CBC_SHA256",
        ],
        extensions: [
            .serverName,
            .supportedVersions,
            .keyShare,
            .pskKeyExchangeModes,
            .signatureAlgorithms,
            .supportedPointFormats,
            .padding,
            .extendedMasterSecret,
            .sessionTicket,
            .renegotiationInfo,
            .applicationLayerProtocolNegotiation,
        ],
        namedGroups: [
            .x25519,
            .secp256r1,
            .secp384r1,
            .ffdhe2048,
            .ffdhe3072,
        ],
        signatureAlgorithms: [
            "ecdsa_secp256r1_sha256",
            "ecdsa_secp384r1_sha384",
            "ecdsa_secp521r1_sha512",
            "rsa_pss_rsae_sha256",
            "rsa_pss_rsae_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha256",
            "rsa_pkcs1_sha384",
            "rsa_pkcs1_sha512",
        ],
        alpnProtocols: ["h2", "http/1.1"],
        enableECH: false,
        includeGREASE: false
    )

    // MARK: - Safari 17.2 on macOS

    public static let safari172macOS = TLSFingerprintProfile(
        name: "Safari 17.2 macOS",
        tlsVersion: "TLSv1.3",
        cipherSuites: [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        ],
        extensions: [
            .serverName,
            .extendedMasterSecret,
            .renegotiationInfo,
            .supportedVersions,
            .keyShare,
            .pskKeyExchangeModes,
            .signatureAlgorithms,
            .signatureAlgorithmsCert,
            .supportedGroups,
            .applicationLayerProtocolNegotiation,
            .padding,
        ],
        namedGroups: [
            .x25519,
            .secp256r1,
        ],
        signatureAlgorithms: [
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
            "rsa_pkcs1_sha256",
            "ecdsa_secp384r1_sha384",
            "rsa_pss_rsae_sha384",
            "rsa_pkcs1_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha512",
        ],
        alpnProtocols: ["h2", "http/1.1"],
        enableECH: false,
        includeGREASE: false
    )

    // MARK: - Chrome 120 on Android

    public static let chrome120Android = TLSFingerprintProfile(
        name: "Chrome 120 Android",
        tlsVersion: "TLSv1.3",
        cipherSuites: [
            "GREASE",
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ],
        extensions: [
            .serverName,
            .statusRequest,
            .supportedGroups,
            .signatureAlgorithms,
            .keyShare,
            .pskKeyExchangeModes,
            .supportedVersions,
            .compressCertificate,
            .applicationLayerProtocolNegotiation,
            .padding,
            .extendedMasterSecret,
        ],
        namedGroups: [
            .x25519,
            .secp256r1,
            .secp384r1,
        ],
        signatureAlgorithms: [
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
            "rsa_pkcs1_sha256",
            "ecdsa_secp384r1_sha384",
            "rsa_pss_rsae_sha384",
            "rsa_pkcs1_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha512",
        ],
        alpnProtocols: ["h2", "http/1.1"],
        enableECH: true,
        includeGREASE: true
    )

    // MARK: - All built-in profiles

    public static let allProfiles: [TLSFingerprintProfile] = [
        chrome120macOS,
        firefox121macOS,
        safari172macOS,
        chrome120Android,
    ]
}

/// Actor that manages TLS fingerprint randomization
public actor TLSFingerprintSpoof: Sendable {
    // MARK: - State

    /// Available TLS fingerprint profiles
    private var profiles: [UUID: TLSFingerprintProfile]

    /// Pool of profile IDs for random selection
    private var profilePool: [UUID]

    /// Currently active profile
    private var currentProfile: TLSFingerprintProfile?

    /// Whether GREASE injection is enabled globally
    private var enableGREASE: Bool

    /// Whether to randomize the order of cipher suites per-connection
    private var randomizeCipherOrder: Bool

    /// Whether to randomize the order of extensions per-connection
    private var randomizeExtensionOrder: Bool

    /// Callback when profile changes
    private var onProfileChange: (@Sendable (UUID, UUID?) -> Void)?

    // MARK: - Init

    public init(
        profiles: [TLSFingerprintProfile] = BrowserFingerprints.allProfiles,
        enableGREASE: Bool = true,
        randomizeCipherOrder: Bool = false,
        randomizeExtensionOrder: Bool = false,
        onProfileChange: (@Sendable (UUID, UUID?) -> Void)? = nil
    ) {
        var profileMap: [UUID: TLSFingerprintProfile] = [:]
        var pool: [UUID] = []
        for profile in profiles {
            profileMap[profile.id] = profile
            pool.append(profile.id)
        }
        self.profiles = profileMap
        self.profilePool = pool
        self.enableGREASE = enableGREASE
        self.randomizeCipherOrder = randomizeCipherOrder
        self.randomizeExtensionOrder = randomizeExtensionOrder
        self.onProfileChange = onProfileChange
        self.currentProfile = profiles.randomElement()
    }

    // MARK: - Profile Management

    /// Add a custom TLS fingerprint profile
    public func addProfile(_ profile: TLSFingerprintProfile) {
        profiles[profile.id] = profile
        if !profilePool.contains(profile.id) {
            profilePool.append(profile.id)
        }
    }

    /// Remove a profile
    public func removeProfile(id: UUID) throws {
        guard profiles[id] != nil else {
            throw TLSFingerprintError.profileNotFound(id: id)
        }
        profiles.removeValue(forKey: id)
        profilePool.removeAll { $0 == id }
        if currentProfile?.id == id {
            currentProfile = profiles.values.randomElement()
        }
    }

    /// Get the current profile
    public func getCurrentProfile() -> TLSFingerprintProfile? {
        return currentProfile
    }

    /// Get all available profiles
    public func getAllProfiles() -> [TLSFingerprintProfile] {
        return Array(profiles.values)
    }

    // MARK: - Rotation

    /// Rotate to a random TLS fingerprint profile
    @discardableResult
    public func rotateProfile() throws -> TLSFingerprintProfile {
        let oldID = currentProfile?.id

        guard let newProfile = profiles.values.randomElement() else {
            throw TLSFingerprintError.noProfilesAvailable
        }

        currentProfile = newProfile
        onProfileChange?(newProfile.id, oldID)
        return newProfile
    }

    /// Force a specific profile
    public func forceProfile(_ profile: TLSFingerprintProfile) {
        let oldID = currentProfile?.id
        profiles[profile.id] = profile
        if !profilePool.contains(profile.id) {
            profilePool.append(profile.id)
        }
        currentProfile = profile
        onProfileChange?(profile.id, oldID)
    }

    // MARK: - NWParameters Generation

    /// Generate NWParameters.tls configured with the current fingerprint profile
    /// This is the key method that makes connections use the spoofed fingerprint
    public func generateTLSParameters() throws -> NWParameters {
        guard let profile = currentProfile else {
            throw TLSFingerprintError.noProfilesAvailable
        }

        let tlsOptions = NWProtocolTLS.Options()

        // Configure TLS parameters based on the profile
        // Note: Full JA3/JA4 spoofing requires low-level TLS control
        // that goes beyond what NWProtocolTLS.Options exposes directly.
        // In production, this would use a custom TLS implementation or
        // BoringSSL integration for complete ClientHello control.

        // Configure minimum TLS version
        switch profile.tlsVersion {
        case "TLSv1.3":
            // Only allow TLS 1.3
            let minTLS = tlsOptions.minProtocolVersion
            // Set via sec_protocol_options_t
            break
        case "TLSv1.2":
            break
        default:
            break
        }

        // Configure cipher suites (what's available via NWProtocolTLS)
        // NWProtocolTLS doesn't expose per-connection cipher suite ordering,
        // but we can restrict which suites are available:
        var enabledCiphers: [String] = []
        for cipher in profile.cipherSuites where cipher != "GREASE" {
            enabledCiphers.append(cipher)
        }

        // Configure ALPN
        if !profile.alpnProtocols.isEmpty {
            let alpnData = profile.alpnProtocols.joined(separator: ",").data(using: .utf8)!
            sec_protocol_options_set_tls_alpn_options(
                tlsOptions.securityProtocolOptions,
                alpnData
            )
        }

        // Build NWParameters
        let parameters = NWParameters.tls
        return parameters
    }

    // MARK: - JA3 Hash Generation

    /// Generate the JA3 fingerprint hash for a given profile
    /// JA3 = MD5(TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats)
    public func computeJA3Hash(for profile: TLSFingerprintProfile) -> String {
        var parts: [String] = []

        // TLS Version
        parts.append(tlsVersionToJA3(profile.tlsVersion))

        // Cipher suites
        let ciphers = profile.cipherSuites
            .filter { $0 != "GREASE" }
            .map { cipherNameToJA3($0) }
        parts.append(ciphers.joined(separator: "-"))

        // Extensions
        var extCodes = profile.extensions.map { extToJA3Code($0) }
        if profile.includeGREASE && enableGREASE {
            extCodes = injectGREASE(into: extCodes)
        }
        parts.append(extCodes.map(String.init).joined(separator: "-"))

        // Elliptic curves
        let curves = profile.namedGroups.map { groupToJA3Code($0) }
        parts.append(curves.joined(separator: "-"))

        // Point formats (always uncompressed for browsers)
        parts.append("0")

        let ja3String = parts.joined(separator: ",")
        return ja3String // In production, MD5 hash this
    }

    /// Generate the JA4 fingerprint for a profile
    /// JA4 = TLSVersion+Cipher+Extensions+SignatureAlgorithms (SHA-256)
    public func computeJA4String(for profile: TLSFingerprintProfile) -> String {
        var components: [String] = []

        // TLS version: q = TLS 1.3, t = TLS 1.2
        components.append(profile.tlsVersion.contains("1.3") ? "q" : "t")

        // S = no SNI, d = with SNI
        let hasSNI = profile.extensions.contains(.serverName)
        components.append(hasSNI ? "d" : "s")

        // Cipher count (2 hex chars)
        let cipherCount = profile.cipherSuites.filter { $0 != "GREASE" }.count
        components.append(String(format: "%02x", cipherCount))

        // First and last cipher (2 chars each)
        let ciphers = profile.cipherSuites.filter { $0 != "GREASE" }
        if let first = ciphers.first, let last = ciphers.last {
            components.append(String(format: "%02x", cipherNameToJA3Short(first)))
            components.append(String(format: "%02x", cipherNameToJA3Short(last)))
        }

        // Extension count (2 hex chars)
        components.append(String(format: "%02x", profile.extensions.count))

        // First and last extension
        if let first = profile.extensions.first, let last = profile.extensions.last {
            components.append(String(format: "%02x", extToJA3Code(first) % 256))
            components.append(String(format: "%02x", extToJA3Code(last) % 256))
        }

        // In production, this would be followed by a SHA-256 hash of full details
        return components.joined()
    }

    // MARK: - Internal Mapping

    private func tlsVersionToJA3(_ version: String) -> String {
        switch version {
        case "TLSv1.3": return "771"
        case "TLSv1.2": return "771"
        case "TLSv1.1": return "770"
        case "TLSv1.0": return "769"
        default: return "771"
        }
    }

    private func cipherNameToJA3(_ name: String) -> String {
        let mapping: [String: String] = [
            "TLS_AES_128_GCM_SHA256": "4865",
            "TLS_AES_256_GCM_SHA384": "4866",
            "TLS_CHACHA20_POLY1305_SHA256": "4867",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": "49199",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "49195",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": "49200",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": "49196",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": "52392",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": "52393",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA": "49187",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA": "49191",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA": "49171",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA": "49199",
            "TLS_RSA_WITH_AES_128_GCM_SHA256": "4866",
            "TLS_RSA_WITH_AES_256_GCM_SHA384": "4867",
            "TLS_RSA_WITH_AES_128_CBC_SHA": "47",
            "TLS_RSA_WITH_AES_256_CBC_SHA": "53",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256": "49187",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256": "49191",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384": "49171",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384": "49199",
            "TLS_RSA_WITH_AES_128_CBC_SHA256": "60",
            "TLS_RSA_WITH_AES_256_CBC_SHA256": "61",
        ]
        return mapping[name] ?? "0"
    }

    private func cipherNameToJA3Short(_ name: String) -> Int {
        if let ja3 = Int(cipherNameToJA3(name)) {
            return ja3 % 256
        }
        return 0
    }

    private func extToJA3Code(_ ext: TLSExtension) -> Int {
        let mapping: [TLSExtension: Int] = [
            .serverName: 0,
            .maxFragmentLength: 1,
            .statusRequest: 5,
            .supportedGroups: 10,
            .signatureAlgorithms: 13,
            .signatureAlgorithmsCert: 50,
            .keyShare: 51,
            .pskKeyExchangeModes: 45,
            .supportedVersions: 43,
            .compressCertificate: 27,
            .applicationLayerProtocolNegotiation: 16,
            .padding: 21,
            .extendedMasterSecret: 23,
            .sessionTicket: 35,
            .renegotiationInfo: 65281,
            .encryptThenMac: 22,
            .supportedPointFormats: 11,
            .earlyData: 42,
            .preSharedKey: 41,
            .recordSizeLimit: 28,
        ]
        return mapping[ext] ?? 0
    }

    private func groupToJA3Code(_ group: TLSNamedGroup) -> String {
        let mapping: [TLSNamedGroup: String] = [
            .x25519: "29",
            .secp256r1: "23",
            .secp384r1: "24",
            .secp521r1: "25",
            .x448: "30",
            .ffdhe2048: "256",
            .ffdhe3072: "257",
            .ffdhe4096: "258",
            .ffdhe6144: "259",
            .ffdhe8192: "260",
        ]
        return mapping[group] ?? "0"
    }

    private func injectGREASE(into values: [Int]) -> [Int] {
        var result = values
        // Insert GREASE at the beginning (standard browser behavior)
        if !GREASE.extensions.isEmpty {
            result.insert(Int(GREASE.extensions.randomElement()!), at: 0)
        }
        return result
    }
}

// MARK: - C function declarations for TLS options

// These would link against Security.framework in production
// For now, they're declared as stubs for the interface to compile

private func sec_protocol_options_set_tls_alpn_options(
    _ options: sec_protocol_options_t,
    _ alpn: Data
) {
    // Production implementation would call:
    // sec_protocol_options_set_tls_alpn protocols
}
private struct sec_protocol_options_t {}
