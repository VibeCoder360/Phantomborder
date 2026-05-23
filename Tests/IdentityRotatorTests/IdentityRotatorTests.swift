import XCTest
@testable import IdentityRotator

/// Tests for the identity manager and key generation.
@available(macOS 15.0, *)
@MainActor
final class IdentityManagerTests: XCTestCase {

    func testGenerateCurve25519Identity() {
        let manager = IdentityManager()
        manager.preferredKeyType = .curve25519
        let identity = manager.generateIdentity()

        XCTAssertNotNil(identity.publicKey)
        XCTAssertNotNil(identity.privateKey)
        XCTAssertFalse(identity.publicKey.isEmpty)
        XCTAssertFalse(identity.privateKey.isEmpty)
        XCTAssertFalse(identity.fingerprint.isEmpty)
        XCTAssertNotNil(manager.currentIdentity)
        XCTAssertEqual(manager.currentIdentity?.id, identity.id)
    }

    func testGenerateP256Identity() {
        let manager = IdentityManager()
        manager.preferredKeyType = .p256
        let identity = manager.generateIdentity()

        XCTAssertFalse(identity.publicKey.isEmpty)
        XCTAssertFalse(identity.fingerprint.isEmpty)
    }

    func testRotateIdentity() {
        let manager = IdentityManager()
        let first = manager.generateIdentity()
        let rotated = manager.rotateIdentity()

        XCTAssertNotEqual(first.id, rotated.id)
        XCTAssertEqual(manager.currentIdentity?.id, rotated.id)
    }

    func testIdentityHistoryTrimmed() {
        let manager = IdentityManager()
        manager.maxHistorySize = 3

        for _ in 0..<5 {
            manager.generateIdentity()
        }

        XCTAssertLessThanOrEqual(manager.identityHistory.count, 3)
    }

    func testResetClearsAll() {
        let manager = IdentityManager()
        manager.generateIdentity()
        manager.generateIdentity()

        manager.reset()

        XCTAssertNil(manager.currentIdentity)
        XCTAssertTrue(manager.identityHistory.isEmpty)
    }
}

/// Tests for tunnel identity model.
final class TunnelIdentityTests: XCTestCase {

    func testFingerprintGeneration() {
        let publicKey = Data([0x01, 0x02, 0x03, 0x04])
        let fingerprint = TunnelIdentity.computeFingerprint(publicKey: publicKey)
        XCTAssertFalse(fingerprint.isEmpty)
        XCTAssertEqual(fingerprint.count, 64) // SHA256 hex string
    }

    func testCodableRoundTrip() throws {
        let identity = TunnelIdentity(
            publicKey: Data([0x01]),
            privateKey: Data([0x02]),
            certificate: nil,
            createdAt: Date(),
            expiresAt: Date().addingTimeInterval(3600),
            fingerprint: "abc123"
        )

        let encoder = JSONEncoder()
        let data = try encoder.encode(identity)

        let decoder = JSONDecoder()
        let decoded = try decoder.decode(TunnelIdentity.self, from: data)

        XCTAssertEqual(decoded.id, identity.id)
        XCTAssertEqual(decoded.fingerprint, identity.fingerprint)
    }
}
