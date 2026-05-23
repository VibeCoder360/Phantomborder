// IdentityRotator.swift — Main orchestrator for the identity rotation engine
// Coordinates proxy rotation, DNS prevention, WebRTC blocking, header scrubbing,
// TLS fingerprint spoofing, and MAC randomization into a unified per-session identity

import Foundation
import CoreProxy
import Network
import Collections

/// Errors from the Identity Rotator orchestrator
public enum IdentityRotatorError: Error, Sendable, LocalizedError {
    case notInitialized
    case noProfilesAvailable
    case rotationFailed(reason: String)
    case componentError(component: String, error: String)

    public var errorDescription: String? {
        switch self {
        case .notInitialized:
            return "IdentityRotator not initialized"
        case .noProfilesAvailable:
            return "No identity profiles available"
        case .rotationFailed(let reason):
            return "Identity rotation failed: \(reason)"
        case .componentError(let comp, let err):
            return "\(comp) error: \(err)"
        }
    }
}

/// The main Identity Rotator engine — coordinates all identity rotation components
public actor IdentityRotator: Sendable {
    // MARK: - Sub-components

    private let proxyRotator: ProxyChainRotator
    private let dnsPreventor: DNSLeakPreventor
    private let webrtcPreventor: WebRTCLeakPreventor
    private let headerScrubber: HTTPHeaderScrubber
    private let tlsSpoof: TLSFingerprintSpoof
    private let macRandomizer: MACAddressRandomizer

    // MARK: - Identity Profiles

    /// Available identity profiles
    private var identityProfiles: [UUID: IdentityProfile] = [:]

    /// Current active identity profile
    private var currentIdentity: IdentityProfile?

    /// Whether the rotator is active
    public private(set) var isActive: Bool

    // MARK: - Session State

    /// Current session ID
    private var sessionID: UUID?

    /// Session start time
    private var sessionStartTime: Date?

    /// Total rotations performed this session
    private var rotationCount: Int = 0

    /// Callback for rotation events
    private var onRotation: (@Sendable (RotationEvent) -> Void)?

    // MARK: - Init (Simple)

    /// Create with defaults — uses built-in browser fingerprints and standard resolvers
    public convenience init(
        proxyEndpoints: [ProxyEndpoint],
        proxyConfig: ProxyRotationConfig = ProxyRotationConfig(),
        onRotation: (@Sendable (RotationEvent) -> Void)? = nil
    ) {
        let dns = DNSLeakPreventor()
        let webrtc = WebRTCLeakPreventor()
        let headers = HTTPHeaderScrubber()
        let tls = TLSFingerprintSpoof()
        let mac = MACAddressRandomizer()

        self.init(
            proxyEndpoints: proxyEndpoints,
            proxyConfig: proxyConfig,
            dnsPreventor: dns,
            webrtcPreventor: webrtc,
            headerScrubber: headers,
            tlsSpoof: tls,
            macRandomizer: mac,
            onRotation: onRotation
        )
    }

    // MARK: - Init (Full)

    /// Create with all custom components
    public init(
        proxyEndpoints: [ProxyEndpoint],
        proxyConfig: ProxyRotationConfig = ProxyRotationConfig(),
        dnsPreventor: DNSLeakPreventor,
        webrtcPreventor: WebRTCLeakPreventor,
        headerScrubber: HTTPHeaderScrubber,
        tlsSpoof: TLSFingerprintSpoof,
        macRandomizer: MACAddressRandomizer,
        onRotation: (@Sendable (RotationEvent) -> Void)? = nil
    ) {
        precondition(!proxyEndpoints.isEmpty, "IdentityRotator requires at least one proxy endpoint")

        self.proxyRotator = ProxyChainRotator(
            endpoints: proxyEndpoints,
            config: proxyConfig
        )
        self.dnsPreventor = dnsPreventor
        self.webrtcPreventor = webrtcPreventor
        self.headerScrubber = headerScrubber
        self.tlsSpoof = tlsSpoof
        self.macRandomizer = macRandomizer
        self.isActive = false
        self.onRotation = onRotation

        // Generate default identity profiles from TLS fingerprints
        for profile in BrowserFingerprints.allProfiles {
            let identity = IdentityProfile(
                name: profile.name,
                tlsProfile: profile,
                blockWebRTC: true,
                scrubHeaders: true
            )
            identityProfiles[identity.id] = identity
        }
    }

    // MARK: - Session Lifecycle

    /// Start a new identity rotation session
    /// Call this when the tunnel connects
    public func startSession() throws {
        let sessionUUID = UUID()
        sessionID = sessionUUID
        sessionStartTime = Date()
        rotationCount = 0
        isActive = true

        // Reset proxy rotator for new session
        Task {
            await proxyRotator.resetForNewSession()
        }

        // Perform initial rotation
        try rotateIdentity(trigger: .sessionStart)

        onRotation?(RotationEvent(trigger: .sessionStart))
    }

    /// End the current session
    /// Call this when the tunnel disconnects
    public func endSession() async throws {
        isActive = false

        // Restore original MAC addresses
        try? await macRandomizer.restoreAll()

        // Clear DNS cache
        await dnsPreventor.clearCache()

        sessionID = nil
        sessionStartTime = nil
        rotationCount = 0
    }

    /// Check if a session is active
    public func isSessionActive() -> Bool {
        return isActive && sessionID != nil
    }

    /// Get current session info
    public func getSessionInfo() -> SessionInfo? {
        guard let id = sessionID, let start = sessionStartTime else { return nil }
        return SessionInfo(
            sessionID: id,
            startTime: start,
            duration: Date().timeIntervalSince(start),
            rotationCount: rotationCount,
            currentIdentityName: currentIdentity?.name,
            currentProxyDescription: (try? await proxyRotator.peekCurrentProxy()?.description) ?? "none"
        )
    }

    // MARK: - Identity Rotation

    /// Perform a full identity rotation — rotates proxy, TLS, DNS, headers, MAC
    public func rotateIdentity(trigger: RotationEvent.RotationTrigger = .manual) throws {
        guard isActive else {
            throw IdentityRotatorError.notInitialized
        }

        let oldTLSID = currentIdentity?.tlsProfile.id
        let oldDNSID = await dnsPreventor.getCurrentResolver()?.id

        // 1. Rotate proxy endpoint
        let oldProxyID = await proxyRotator.peekCurrentProxy()?.id
        try? Task { try await self.proxyRotator.rotate(trigger: trigger) }.value

        // 2. Rotate TLS fingerprint
        let newTLSProfile = try tlsSpoof.rotateProfile()
        let newTLSID = newTLSProfile.id

        // 3. Rotate DNS resolver
        let newDNS = await dnsPreventor.cycleResolver(trigger: trigger)
        let newDNSID = newDNS.id

        // 4. Rotate User-Agent
        Task { await headerScrubber.rotateUserAgent() }

        // 5. Build new identity profile
        let newIdentity = IdentityProfile(
            name: newTLSProfile.name,
            tlsProfile: newTLSProfile,
            preferredDNS: newDNSID,
            userAgent: await headerScrubber.getCurrentUserAgent(),
            acceptLanguage: await headerScrubber.getCurrentAcceptLanguage(),
            blockWebRTC: true,
            scrubHeaders: true
        )
        currentIdentity = newIdentity
        rotationCount += 1

        // Emit event
        onRotation?(RotationEvent(
            trigger: trigger,
            previousProxyID: oldProxyID,
            newProxyID: await proxyRotator.peekCurrentProxy()?.id,
            previousTLSProfileID: oldTLSID,
            newTLSProfileID: newTLSID,
            previousDNSResolverID: oldDNSID,
            newDNSResolverID: newDNSID
        ))
    }

    // MARK: - Per-Request Identity

    /// Get the current proxy endpoint for a new connection
    /// May trigger rotation depending on strategy
    public func getProxyForConnection() throws -> ProxyEndpoint {
        return try Task { try await self.proxyRotator.currentProxy() }.value
    }

    /// Get TLS parameters for a new connection
    public func getTLSParameters() throws -> NWParameters {
        return try tlsSpoof.generateTLSParameters()
    }

    /// Scrub HTTP headers for a connection
    public func scrubHeaders(_ headers: [String: String]) -> [String: String] {
        return Task { await self.headerScrubber.scrubHeaders(headers) }.value
    }

    /// Check if a connection should be blocked (WebRTC, DNS leak)
    public func shouldBlockConnection(
        remoteHost: String,
        remotePort: UInt16
    ) -> Bool {
        // Check WebRTC blocking
        let blockWebRTC = Task {
            await self.webrtcPreventor.shouldBlockConnection(
                remoteHost: remoteHost,
                remotePort: remotePort
            )
        }
        if blockWebRTC.value { return true }

        // Check DNS leak prevention
        let blockDNS = Task {
            await self.dnsPreventor.shouldIntercept(
                destinationHost: remoteHost,
                destinationPort: remotePort
            )
        }
        return blockDNS.value
    }

    /// Resolve a domain using encrypted DNS
    public func resolveDNS(domain: String) async throws -> DNSResult {
        return try await dnsPreventor.resolve(domain: domain)
    }

    /// Generate firewall rules for leak prevention
    public func getLeakPreventionRules() -> [FirewallRuleRepresentation] {
        return Task { await self.webrtcPreventor.generateFirewallRules() }.value
    }

    // MARK: - Component Access

    /// Get proxy rotator for direct control
    public func getProxyRotator() -> ProxyChainRotator {
        return proxyRotator
    }

    /// Get DNS preventor for direct control
    public func getDNSPreventor() -> DNSLeakPreventor {
        return dnsPreventor
    }

    /// Get WebRTC preventor for direct control
    public func getWebRTCPreventor() -> WebRTCLeakPreventor {
        return webrtcPreventor
    }

    /// Get header scrubber for direct control
    public func getHeaderScrubber() -> HTTPHeaderScrubber {
        return headerScrubber
    }

    /// Get TLS spoof for direct control
    public func getTLSSpoof() -> TLSFingerprintSpoof {
        return tlsSpoof
    }

    /// Get MAC randomizer for direct control
    public func getMACRandomizer() -> MACAddressRandomizer {
        return macRandomizer
    }

    // MARK: - Configuration Updates

    /// Update proxy endpoints
    public func updateProxyEndpoints(_ endpoints: [ProxyEndpoint]) {
        Task { await proxyRotator.updateEndpoints(endpoints) }
    }

    /// Update proxy rotation config
    public func updateProxyConfig(_ config: ProxyRotationConfig) {
        Task { await proxyRotator.updateConfig(config) }
    }

    /// Update DNS resolvers
    public func updateDNSResolvers(_ resolvers: [DNSResolver]) {
        Task { await dnsPreventor.updateResolvers(resolvers) }
    }

    /// Set WebRTC blocking enabled
    public func setWebRTCBlocking(enabled: Bool) {
        Task { await webrtcPreventor.setEnabled(enabled) }
    }

    /// Set header scrubbing enabled
    public func setHeaderScrubbing(enabled: Bool) {
        Task { await headerScrubber.setEnabled(enabled) }
    }

    /// Set MAC randomization enabled
    public func setMACRandomization(enabled: Bool) {
        Task { await macRandomizer.setEnabled(enabled) }
    }

    /// Set rotation callback
    public func setRotationHandler(_ handler: (@Sendable (RotationEvent) -> Void)?) {
        self.onRotation = handler
    }
}

// MARK: - Session Info

public struct SessionInfo: Sendable, Codable {
    public let sessionID: UUID
    public let startTime: Date
    public let duration: TimeInterval
    public let rotationCount: Int
    public let currentIdentityName: String?
    public let currentProxyDescription: String

    public var formattedDuration: String {
        let minutes = Int(duration) / 60
        let seconds = Int(duration) % 60
        return "\(minutes)m \(seconds)s"
    }
}
