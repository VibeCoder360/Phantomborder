// Integration tests for IdentityRotator orchestrator

import Testing
import Foundation
@testable import IdentityRotator
@testable import CoreProxy

// MARK: - Identity Rotator Integration Tests

@Test func rotatorCreatesWithProxyEndpoints() async {
    let endpoints = [
        ProxyEndpoint(address: "proxy1.test", port: 1080, protocol: .socks5),
        ProxyEndpoint(address: "proxy2.test", port: 1081, protocol: .http),
    ]

    let rotator = IdentityRotator(proxyEndpoints: endpoints)

    // Should initialize without error
    #expect(!await rotator.isSessionActive())
}

@Test func rotatorStartsAndEndsSession() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy1.test", port: 1080, protocol: .socks5),
        ProxyEndpoint(address: "proxy2.test", port: 1081, protocol: .http),
    ]

    let rotator = IdentityRotator(proxyEndpoints: endpoints)

    // Start session
    try await rotator.startSession()
    #expect(await rotator.isSessionActive())

    let info = await rotator.getSessionInfo()
    #expect(info != nil)
    #expect(info!.rotationCount == 1) // Initial rotation on session start

    // End session
    try await rotator.endSession()
    #expect(!await rotator.isSessionActive())
}

@Test func rotatorPerformsFullRotation() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy1.test", port: 1080, protocol: .socks5),
        ProxyEndpoint(address: "proxy2.test", port: 1081, protocol: .http),
        ProxyEndpoint(address: "proxy3.test", port: 1082, protocol: .https),
    ]

    var receivedEvents: [RotationEvent] = []
    let rotator = IdentityRotator(proxyEndpoints: endpoints) { event in
        receivedEvents.append(event)
    }

    try await rotator.startSession()

    // Perform manual rotation
    try await rotator.rotateIdentity(trigger: .manual)

    let info = await rotator.getSessionInfo()
    #expect(info?.rotationCount == 2) // sessionStart + manual

    // Should have received rotation events
    #expect(receivedEvents.count >= 2)

    try await rotator.endSession()
}

@Test func rotatorScrubsHeadersInSession() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy.test", port: 1080, protocol: .socks5),
    ]

    let rotator = IdentityRotator(proxyEndpoints: endpoints)
    try await rotator.startSession()

    let headers: [String: String] = [
        "Host": "example.com",
        "X-Forwarded-For": "192.168.1.1",
        "Via": "1.1 proxy",
        "User-Agent": "UniqueBrowser/1.0",
    ]

    let scrubbed = await rotator.scrubHeaders(headers)

    #expect(scrubbed["X-Forwarded-For"] == nil)
    #expect(scrubbed["Via"] == nil)
    #expect(scrubbed["Host"] == "example.com")
    #expect(scrubbed["User-Agent"] != "UniqueBrowser/1.0")

    try await rotator.endSession()
}

@Test func rotatorBlocksWebRTCConnections() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy.test", port: 1080, protocol: .socks5),
    ]

    let rotator = IdentityRotator(proxyEndpoints: endpoints)
    try await rotator.startSession()

    let shouldBlockSTUN = await rotator.shouldBlockConnection(
        remoteHost: "stun.l.google.com",
        remotePort: 19302
    )
    #expect(shouldBlockSTUN)

    let shouldNotBlockAPI = await rotator.shouldBlockConnection(
        remoteHost: "api.example.com",
        remotePort: 443
    )
    #expect(!shouldNotBlockAPI)

    try await rotator.endSession()
}

@Test func rotatorGeneratesLeakPreventionRules() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy.test", port: 1080, protocol: .socks5),
    ]

    let rotator = IdentityRotator(proxyEndpoints: endpoints)
    try await rotator.startSession()

    let rules = await rotator.getLeakPreventionRules()
    #expect(!rules.isEmpty)

    try await rotator.endSession()
}

@Test func rotatorRotatesBeforeSessionStartFails() async {
    let endpoints = [
        ProxyEndpoint(address: "proxy.test", port: 1080, protocol: .socks5),
    ]

    let rotator = IdentityRotator(proxyEndpoints: endpoints)

    do {
        try await rotator.rotateIdentity(trigger: .manual)
        #expect(Bool(false), "Should have thrown — not initialized")
    } catch IdentityRotatorError.notInitialized {
        #expect(true)
    } catch {
        #expect(Bool(false), "Wrong error type: \(error)")
    }
}

@Test func rotatorSessionInfoTracksRotations() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy.test", port: 1080, protocol: .socks5),
    ]

    let rotator = IdentityRotator(proxyEndpoints: endpoints)
    try await rotator.startSession()

    // Initial rotation count should be 1 (session start)
    let info1 = await rotator.getSessionInfo()
    #expect(info1?.rotationCount == 1)

    // Manual rotation
    try await rotator.rotateIdentity(trigger: .manual)
    let info2 = await rotator.getSessionInfo()
    #expect(info2?.rotationCount == 2)

    try await rotator.endSession()
}

@Test func rotatorUpdatesProxyEndpoints() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy.test", port: 1080, protocol: .socks5),
    ]

    let rotator = IdentityRotator(proxyEndpoints: endpoints)
    try await rotator.startSession()

    let newEndpoints = [
        ProxyEndpoint(address: "new-proxy.test", port: 9090, protocol: .socks5),
        ProxyEndpoint(address: "backup-proxy.test", port: 9091, protocol: .http),
    ]

    await rotator.updateProxyEndpoints(newEndpoints)

    let proxy = try await rotator.getProxyForConnection()
    let found = newEndpoints.contains { $0.id == proxy.id }
    #expect(found)

    try await rotator.endSession()
}

// MARK: - Identity Profile Tests

@Test func defaultHeaderScrubRulesCoverKeyHeaders() async {
    let rules = defaultHeaderScrubRules

    let headerNames = rules.map(\.headerName.lowercased())

    #expect(headerNames.contains("x-forwarded-for"))
    #expect(headerNames.contains("via"))
    #expect(headerNames.contains("user-agent"))
    #expect(headerNames.contains("x-real-ip"))
    #expect(headerNames.contains("forwarded"))
}

@Test func defaultWebRTCRulesCoverKeyPorts() async {
    let rules = defaultWebRTCBlockRules

    let portRules = rules.filter { $0.domain == "*" }
    let ports = Set(portRules.compactMap(\.port))

    #expect(ports.contains(3478))
    #expect(ports.contains(3479))
    #expect(ports.contains(5349))
    #expect(ports.contains(5350))

    let domainRules = rules.filter { $0.domain != "*" }
    let hasGoogleSTUN = domainRules.contains { $0.domain.contains("google") }
    #expect(hasGoogleSTUN)
}

@Test func rotationEventCreation() async {
    let event = RotationEvent(
        trigger: .manual,
        previousProxyID: UUID(),
        newProxyID: UUID(),
        previousTLSProfileID: UUID(),
        newTLSProfileID: UUID(),
        previousDNSResolverID: UUID(),
        newDNSResolverID: UUID()
    )

    #expect(event.trigger == .manual)
    #expect(event.timestamp <= Date())
}

@Test func sessionInfoFormatting() async {
    let info = SessionInfo(
        sessionID: UUID(),
        startTime: Date().addingTimeInterval(-125),
        duration: 125,
        rotationCount: 5,
        currentIdentityName: "Chrome 120 macOS",
        currentProxyDescription: "socks5://proxy.test:1080"
    )

    #expect(info.formattedDuration.contains("m"))
    #expect(info.formattedDuration.contains("s"))
}
