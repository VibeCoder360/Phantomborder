import Foundation
import CryptoKit

@available(macOS 15.0, *)
@MainActor
public final class IdentityManager: Sendable {
    /// The currently active tunnel identity.
    public private(set) var currentIdentity: TunnelIdentity?

    /// Historical record of all identities generated in this session.
    public private(set) var identityHistory: [TunnelIdentity] = []

    /// Key store for secure persistence.
    private let keyStore = SecureKeyStore()

    /// Automatic rotation timer.
    private var rotationTimer: Timer?

    /// Interval between automatic rotations (default: 1 hour).
    public var rotationInterval: TimeInterval = 3600 {
        didSet {
            if rotationInterval > 0 {
                startAutoRotation()
            } else {
                stopAutoRotation()
            }
        }
    }

    /// Maximum number of identities to retain in history.
    public var maxHistorySize: Int = 20

    /// Key type used for identity generation.
    public enum KeyType: Sendable {
        case curve25519
        case p256
    }

    public var preferredKeyType: KeyType = .curve25519

    // MARK: - Identity Generation

    /// Generate a new tunnel identity using the preferred key type.
    public func generateIdentity() -> TunnelIdentity {
        let identity: TunnelIdentity

        switch preferredKeyType {
        case .curve25519:
            identity = generateCurve25519Identity()
        case .p256:
            identity = generateP256Identity()
        }

        // Persist private key securely
        keyStore.storeKey(identity.privateKey, for: identity.id.uuidString)

        // Update state
        currentIdentity = identity
        appendToHistory(identity)

        return identity
    }

    /// Rotate to a new identity, deprecating the current one.
    /// Returns the new identity.
    public func rotateIdentity() -> TunnelIdentity {
        let oldIdentity = currentIdentity
        let newIdentity = generateIdentity()

        // Clean up old private key from keychain
        if let old = oldIdentity {
            keyStore.deleteKey(identifier: old.id.uuidString)
        }

        return newIdentity
    }

    // MARK: - History Management

    private func appendToHistory(_ identity: TunnelIdentity) {
        identityHistory.append(identity)

        // Trim history to max size
        while identityHistory.count > maxHistorySize {
            let removed = identityHistory.removeFirst()
            keyStore.deleteKey(identifier: removed.id.uuidString)
        }
    }

    /// Clear all identities and history.
    public func reset() {
        stopAutoRotation()
        for identity in identityHistory {
            keyStore.deleteKey(identifier: identity.id.uuidString)
        }
        currentIdentity = nil
        identityHistory = []
    }

    // MARK: - Auto Rotation

    public func startAutoRotation() {
        guard rotationInterval > 0 else { return }
        stopAutoRotation()
        rotationTimer = Timer.scheduledTimer(withTimeInterval: rotationInterval, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.rotateIdentity()
            }
        }
    }

    public func stopAutoRotation() {
        rotationTimer?.invalidate()
        rotationTimer = nil
    }

    // MARK: - Key Generation (Internal)

    private func generateCurve25519Identity() -> TunnelIdentity {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let publicKey = privateKey.publicKey
        let publicKeyData = publicKey.rawRepresentation
        let privateKeyData = privateKey.rawRepresentation

        let fingerprint = TunnelIdentity.computeFingerprint(publicKey: publicKeyData)
        let now = Date()
        let expiresAt = now.addingTimeInterval(30 * 24 * 3600) // 30 days

        return TunnelIdentity(
            publicKey: publicKeyData,
            privateKey: privateKeyData,
            certificate: nil,
            createdAt: now,
            expiresAt: expiresAt,
            fingerprint: fingerprint
        )
    }

    private func generateP256Identity() -> TunnelIdentity {
        let privateKey = P256.Signing.PrivateKey()
        let publicKeyData = privateKey.publicKey.rawRepresentation
        let privateKeyData = privateKey.rawRepresentation

        let fingerprint = TunnelIdentity.computeFingerprint(publicKey: publicKeyData)
        let now = Date()
        let expiresAt = now.addingTimeInterval(365 * 24 * 3600) // 1 year

        return TunnelIdentity(
            publicKey: publicKeyData,
            privateKey: privateKeyData,
            certificate: nil,
            createdAt: now,
            expiresAt: expiresAt,
            fingerprint: fingerprint
        )
    }

    deinit {
        rotationTimer?.invalidate()
    }
}
