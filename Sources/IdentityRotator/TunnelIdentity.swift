import Foundation
import CryptoKit

/// Represents a tunnel identity: a keypair with optional certificate and metadata.
public struct TunnelIdentity: Sendable, Codable, Identifiable {
    public let id: UUID
    public let publicKey: Data
    public let privateKey: Data  // encrypted at rest (Secure Enclave when available)
    public let certificate: Data?
    public let createdAt: Date
    public let expiresAt: Date
    public let fingerprint: String

    public init(
        id: UUID = UUID(),
        publicKey: Data,
        privateKey: Data,
        certificate: Data? = nil,
        createdAt: Date = Date(),
        expiresAt: Date,
        fingerprint: String
    ) {
        self.id = id
        self.publicKey = publicKey
        self.privateKey = privateKey
        self.certificate = certificate
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.fingerprint = fingerprint
    }

    /// Compute a human-readable SHA-256 fingerprint from public key data.
    static func computeFingerprint(publicKey: Data) -> String {
        let digest = SHA256.hash(data: publicKey)
        return digest
            .map { String(format: "%02x", $0) }
            .joined()
    }

    /// Check if this identity has expired.
    public var isExpired: Bool {
        Date() > expiresAt
    }

    // MARK: - Coding

    public enum CodingKeys: String, CodingKey {
        case id, publicKey, privateKey, certificate
        case createdAt, expiresAt, fingerprint
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        publicKey = try container.decode(Data.self, forKey: .publicKey)
        privateKey = try container.decode(Data.self, forKey: .privateKey)
        certificate = try container.decodeIfPresent(Data.self, forKey: .certificate)
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        expiresAt = try container.decode(Date.self, forKey: .expiresAt)
        fingerprint = try container.decode(String.self, forKey: .fingerprint)
    }
}
