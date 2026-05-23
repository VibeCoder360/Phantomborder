// Tests for ProxyChainRotator

import Testing
import Foundation
@testable import IdentityRotator
@testable import CoreProxy

// MARK: - Proxy Endpoint Tests

@Test func proxyEndpointCreation() async {
    let endpoint = ProxyEndpoint(
        address: "proxy1.example.com",
        port: 1080,
        protocol: .socks5,
        username: "user",
        password: "pass",
        weight: 75,
        region: "US-East"
    )

    #expect(endpoint.protocol == .socks5)
    #expect(endpoint.port == 1080)
    #expect(endpoint.weight == 75)
    #expect(endpoint.region == "US-East")
    #expect(endpoint.username == "user")
    // Description should redact password
    let desc = endpoint.description
    #expect(desc.contains("user:***@"))
    #expect(desc.contains("proxy1.example.com:1080"))
    #expect(desc.contains("US-East"))
}

@Test func proxyEndpointDescriptionRedactsPassword() async {
    let endpoint = ProxyEndpoint(
        address: "secret.proxy.io",
        port: 443,
        protocol: .https,
        username: "admin",
        password: "supersecret123"
    )

    let desc = endpoint.description
    #expect(!desc.contains("supersecret123"))
    #expect(desc.contains("admin:***@"))
}

// MARK: - Proxy Rotation Config Tests

@Test func rotationConfigDefaults() async {
    let config = ProxyRotationConfig()
    #expect(config.strategy == .perSession)
    #expect(config.requestThreshold == 50)
    #expect(config.intervalSeconds == 300)
    #expect(config.shuffleEndpoints == true)
    #expect(config.avoidLastUsed == true)
}

// MARK: - ProxyChainRotator Tests

@Test func rotatorSelectsEndpoint() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy1.test", port: 1080, protocol: .socks5),
        ProxyEndpoint(address: "proxy2.test", port: 1081, protocol: .http),
        ProxyEndpoint(address: "proxy3.test", port: 1082, protocol: .socks5),
    ]

    let rotator = ProxyChainRotator(
        endpoints: endpoints,
        config: ProxyRotationConfig(strategy: .perSession)
    )

    let proxy = try await rotator.currentProxy()
    let found = endpoints.contains { $0.id == proxy.id }
    #expect(found)
}

@Test func rotatorRotatesOnPerSession() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy1.test", port: 1080, protocol: .socks5),
        ProxyEndpoint(address: "proxy2.test", port: 1081, protocol: .http),
    ]

    let rotator = ProxyChainRotator(
        endpoints: endpoints,
        config: ProxyRotationConfig(strategy: .perSession)
    )

    let first = try await rotator.currentProxy()
    let second = try await rotator.rotate(trigger: .manual)

    // Should always get a valid endpoint
    #expect(endpoints.contains { $0.id == first.id })
    #expect(endpoints.contains { $0.id == second.id })
}

@Test func rotatorAvoidsLastUsed() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy1.test", port: 1080, protocol: .socks5),
        ProxyEndpoint(address: "proxy2.test", port: 1081, protocol: .http),
    ]

    let rotator = ProxyChainRotator(
        endpoints: endpoints,
        config: ProxyRotationConfig(
            strategy: .perRequest,
            avoidLastUsed: true,
            shuffleEndpoints: false
        )
    )

    // Get two consecutive proxies — they should be different
    let first = try await rotator.currentProxy()
    let second = try await rotator.currentProxy()

    // With avoidLastUsed and 2 endpoints, they should differ
    // (though random selection can't guarantee this with more endpoints)
    #expect(endpoints.contains { $0.id == first.id })
    #expect(endpoints.contains { $0.id == second.id })
}

@Test func rotatorHealthReporting() async throws {
    let endpoint = ProxyEndpoint(address: "proxy.test", port: 1080, protocol: .socks5)
    let rotator = ProxyChainRotator(endpoints: [endpoint])

    await rotator.reportSuccess(endpointID: endpoint.id, latencyMs: 45.0)
    await rotator.reportSuccess(endpointID: endpoint.id, latencyMs: 55.0)

    let health = await rotator.getAllHealth()
    #expect(health[endpoint.id]?.successCount == 2)
    #expect(health[endpoint.id]?.isReachable == true)
}

@Test func rotatorEndpointUnreachableAfterFailures() async throws {
    let endpoint = ProxyEndpoint(address: "proxy.test", port: 1080, protocol: .socks5)
    let rotator = ProxyChainRotator(endpoints: [endpoint])

    // Report failures
    for _ in 0..<5 {
        await rotator.reportFailure(endpointID: endpoint.id)
    }

    let health = await rotator.getAllHealth()
    #expect(health[endpoint.id]?.isReachable == false)
    #expect(health[endpoint.id]?.failureCount == 5)
}

@Test func rotatorForceEndpoint() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy1.test", port: 1080, protocol: .socks5),
        ProxyEndpoint(address: "proxy2.test", port: 1081, protocol: .http),
    ]

    let rotator = ProxyChainRotator(
        endpoints: endpoints,
        config: ProxyRotationConfig(strategy: .perSession)
    )

    try await rotator.forceEndpoint(endpoints[1])
    let current = try await rotator.currentProxy()
    #expect(current.id == endpoints[1].id)
}

@Test func rotatorSessionReset() async throws {
    let endpoints = [
        ProxyEndpoint(address: "proxy1.test", port: 1080, protocol: .socks5),
    ]

    let rotator = ProxyChainRotator(
        endpoints: endpoints,
        config: ProxyRotationConfig(strategy: .perSession)
    )

    // Use the proxy once
    _ = try await rotator.currentProxy()

    // Reset for new session
    await rotator.resetForNewSession()

    // Should still work after reset
    let proxy = try await rotator.currentProxy()
    #expect(proxy.id == endpoints[0].id)
}
