import Foundation
import Security

/// Secure key storage using macOS Keychain, with optional Secure Enclave support.
public final class SecureKeyStore: Sendable {
    private let service: String

    public init(service: String = "com.phantomborder.identity-keys") {
        self.service = service
    }

    // MARK: - Store Key

    /// Store key data in the Keychain under the given identifier.
    public func storeKey(_ data: Data, for identifier: String) -> Bool {
        // Delete any existing item first to avoid duplicates
        deleteKey(identifier: identifier)

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: identifier,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]

        let status = SecItemAdd(query as CFDictionary, nil)
        return status == errSecSuccess
    }

    // MARK: - Retrieve Key

    /// Retrieve key data from the Keychain for the given identifier.
    public func retrieveKey(identifier: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: identifier,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess else { return nil }
        return result as? Data
    }

    // MARK: - Delete Key

    /// Delete key data from the Keychain for the given identifier.
    @discardableResult
    public func deleteKey(identifier: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: identifier,
        ]

        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    // MARK: - Secure Enclave (P256 Keys)

    /// Generate a P256 key pair inside the Secure Enclave and store a reference.
    /// Returns a reference data that can be used with SecItemCopyMatching.
    /// Only available on hardware that supports the Secure Enclave.
    @available(macOS 15.0, *)
    func generateSecureEnclaveKey(identifier: String) -> Data? {
        let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .privateKeyUsage,
            nil
        )

        guard let accessControl else { return nil }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: identifier.data(using: .utf8)!,
                kSecAttrAccessControl as String: accessControl,
            ],
        ]

        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            return nil
        }

        // Export public key
        return SecKeyCopyExternalRepresentation(privateKey, nil) as Data?
    }

    /// Retrieve a key stored in the Secure Enclave.
    @available(macOS 15.0, *)
    func retrieveSecureEnclaveKey(identifier: String) -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: identifier.data(using: .utf8)!,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess else { return nil }
        return result as? SecKey
    }

    /// Delete a key stored in the Secure Enclave.
    @discardableResult
    @available(macOS 15.0, *)
    func deleteSecureEnclaveKey(identifier: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: identifier.data(using: .utf8)!,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]

        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}
