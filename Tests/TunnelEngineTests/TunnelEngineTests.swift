import XCTest
@testable import TunnelEngine

/// Tests for the tunnel relay connection management.
@available(macOS 15.0, *)
final class TunnelRelayTests: XCTestCase {

    func testInitialStateIsDisconnected() {
        let relay = TunnelRelay()
        let state = relay.currentState
        if case .disconnected = state {
            // Expected
        } else {
            XCTFail("Expected disconnected state, got \(state)")
        }
    }

    func testTunnelStateTransitions() {
        // Verify the enum cases exist and are equatable
        let disconnected: TunnelState = .disconnected
        let connecting: TunnelState = .connecting
        let connected: TunnelState = .connected
        let reconnecting: TunnelState = .reconnecting

        XCTAssertNotEqual(disconnected, connecting)
        XCTAssertNotEqual(connecting, connected)
        XCTAssertNotEqual(connected, reconnecting)
        XCTAssertEqual(disconnected, .disconnected)
    }
}

/// Tests for tunnel configuration.
final class TunnelConfigTests: XCTestCase {

    func testTunnelConfigCreation() {
        let config = TunnelConfig(
            relayEndpoints: ["relay.phantomborder.com:443"],
            tlsUseCertificatePinning: true,
            keepaliveInterval: 15,
            maxReconnectionAttempts: 10
        )
        XCTAssertEqual(config.relayEndpoints, ["relay.phantomborder.com:443"])
        XCTAssertTrue(config.tlsUseCertificatePinning)
    }

    func testDefaultConfigExists() {
        let config = TunnelConfig.default
        XCTAssertFalse(config.relayEndpoints.isEmpty)
        XCTAssertEqual(config.keepaliveInterval, 15.0)
    }

    func testDevelopmentConfig() {
        let config = TunnelConfig.development
        XCTAssertFalse(config.tlsUseCertificatePinning)
        XCTAssertEqual(config.relayEndpoints, ["localhost:8443"])
    }

    func testHighSecurityConfig() {
        let config = TunnelConfig.highSecurity
        XCTAssertTrue(config.tlsUseCertificatePinning)
        XCTAssertTrue(config.enableDNSOverTLS)
        XCTAssertEqual(config.keepaliveInterval, 5.0)
    }

    func testEndpointResolution() {
        let config = TunnelConfig(relayEndpoints: ["127.0.0.1:8443"])
        let endpoints = config.resolvedEndpoints()
        XCTAssertEqual(endpoints.count, 1)
    }

    func testCodableRoundTrip() throws {
        let config = TunnelConfig.default
        let data = try JSONEncoder().encode(config)
        let decoded = try JSONDecoder().decode(TunnelConfig.self, from: data)
        XCTAssertEqual(decoded.relayEndpoints, config.relayEndpoints)
    }
}
