// FingerprintTests.swift — Phantomborder Integration Tests
// Verify browser fingerprints vary between rotations.
//
// SPDX-License-Identifier: MIT

import XCTest
import Foundation
import CoreProxy
@testable import IdentityRotator

// MARK: - Test 4: Browser Fingerprint Variation

final class FingerprintTests: XCTestCase {

    var rotator: IdentityRotator!

    override func setUp() {
        rotator = IdentityRotator()
    }

    // 4a. Generated fingerprints are unique
    func testGeneratedFingerprintsAreUnique() {
        let fingerprints = Set((0..<100).map { _ in BrowserFingerprint.generate() })
        XCTAssertGreaterThan(fingerprints.count, 95, "Should generate mostly unique fingerprints")
    }

    // 4b. Fingerprint contains required fields
    func testFingerprintHasRequiredFields() {
        let fp = BrowserFingerprint.generate()

        XCTAssertFalse(fp.userAgent.isEmpty)
        XCTAssertFalse(fp.acceptLanguage.isEmpty)
        XCTAssertFalse(fp.screenResolution.isEmpty)
        XCTAssertGreaterThan(fp.colorDepth, 0)
        XCTAssertNotEqual(fp.timezoneOffset, Int.min)
        XCTAssertFalse(fp.platform.isEmpty)
        XCTAssertGreaterThan(fp.hardwareConcurrency, 0)
        XCTAssertFalse(fp.webglVendor.isEmpty)
        XCTAssertFalse(fp.webglRenderer.isEmpty)
    }

    // 4c. Fingerprint varies between rotations
    func testFingerprintVariesBetweenRotations() {
        let endpoints = (0..<10).map { i in
            ProxyEndpoint(host: "relay\(i).example.com", port: 443, region: "region\(i)")
        }

        let config = PhantomProxyConfig(
            proxyEndpoints: endpoints,
            rotationPolicy: RotationPolicy(strategy: .perRequest, interval: 1)
        )
        rotator.configure(endpoints: endpoints, config: config)

        var fingerprints: Set<BrowserFingerprint> = []
        for _ in 0..<10 {
            let _ = rotator.currentEndpoint()
            if let fp = rotator.currentFingerprint() {
                fingerprints.insert(fp)
            }
        }

        XCTAssertGreaterThan(fingerprints.count, 1, "Fingerprints should differ across rotations")
    }

    // 4d. User-Agent variation across fingerprints
    func testUserAgentVariation() {
        let userAgents = Set((0..<200).map { _ in BrowserFingerprint.generate().userAgent })
        XCTAssertGreaterThan(userAgents.count, 1, "Should generate multiple different User-Agents")
    }

    // 4e. Canvas seed varies
    func testCanvasSeedVaries() {
        let seeds = Set((0..<100).map { _ in BrowserFingerprint.generate().canvasSeed })
        XCTAssertEqual(seeds.count, 100, "Every canvas seed should be unique")
    }

    // 4f. fingerprintsDiffer method
    func testFingerprintsDifferMethod() {
        let endpoints = [
            ProxyEndpoint(host: "relay1.example.com", port: 443, region: "us"),
            ProxyEndpoint(host: "relay2.example.com", port: 443, region: "eu"),
        ]

        let config = PhantomProxyConfig(
            proxyEndpoints: endpoints,
            rotationPolicy: RotationPolicy(strategy: .perRequest, interval: 1)
        )
        rotator.configure(endpoints: endpoints, config: config)

        // Generate fingerprints for both endpoints
        let _ = rotator.currentEndpoint()
        rotator.forceRotate()
        let _ = rotator.currentEndpoint()

        XCTAssertTrue(rotator.fingerprintsDiffer())
    }

    // 4g. Resolution variation
    func testResolutionVariation() {
        let resolutions = Set((0..<200).map { _ in BrowserFingerprint.generate().screenResolution })
        XCTAssertGreaterThan(resolutions.count, 1, "Should generate multiple different resolutions")
    }

    // 4h. Timezone variation
    func testTimezoneVariation() {
        let timezones = Set((0..<200).map { _ in BrowserFingerprint.generate().timezoneOffset })
        XCTAssertGreaterThan(timezones.count, 1, "Should generate multiple different timezones")
    }
}
