// Tests for TLSFingerprintSpoof

import Testing
import Foundation
@testable import IdentityRotator
@testable import CoreProxy

// MARK: - Browser Fingerprint Tests

@Test func browserFingerprintsAreAvailable() async {
    let all = BrowserFingerprints.allProfiles
    #expect(all.count >= 4)

    let names = all.map(\.name)
    #expect(names.contains("Chrome 120 macOS"))
    #expect(names.contains("Firefox 121 macOS"))
    #expect(names.contains("Safari 17.2 macOS"))
    #expect(names.contains("Chrome 120 Android"))
}

@Test func chromeFingerprintHasCorrectStructure() async {
    let chrome = BrowserFingerprints.chrome120macOS

    #expect(!chrome.cipherSuites.isEmpty)
    #expect(!chrome.extensions.isEmpty)
    #expect(!chrome.namedGroups.isEmpty)
    #expect(!chrome.signatureAlgorithms.isEmpty)
    #expect(!chrome.alpnProtocols.isEmpty)
    #expect(chrome.includeGREASE == true)
    #expect(chrome.alpnProtocols.contains("h2"))
}

@Test func firefoxFingerprintHasNoGREASE() async {
    let firefox = BrowserFingerprints.firefox121macOS

    #expect(firefox.includeGREASE == false)
    #expect(!firefox.cipherSuites.contains("GREASE"))
    #expect(!firefox.extensions.isEmpty)
}

@Test func safariFingerprintIsMinimal() async {
    let safari = BrowserFingerprints.safari172macOS

    // Safari typically has fewer cipher suites than Chrome
    #expect(safari.namedGroups.count <= 2)
    #expect(safari.includeGREASE == false)
}

// MARK: - TLSFingerprintSpoof Tests

@Test func spoofInitializesWithProfiles() async {
    let spoof = TLSFingerprintSpoof()

    let current = await spoof.getCurrentProfile()
    #expect(current != nil)

    let all = await spoof.getAllProfiles()
    #expect(all.count >= 4)
}

@Test func spoofRotatesProfile() async throws {
    let spoof = TLSFingerprintSpoof()

    let first = await spoof.getCurrentProfile()
    let second = try await spoof.rotateProfile()

    #expect(first != nil)
    #expect(second != nil)
    // Note: may randomly select the same profile again, but that's OK for a pool of 4
}

@Test func spoofForceProfile() async {
    let spoof = TLSFingerprintSpoof()
    let chrome = BrowserFingerprints.chrome120macOS

    await spoof.forceProfile(chrome)
    let current = await spoof.getCurrentProfile()

    #expect(current?.name == "Chrome 120 macOS")
}

@Test func spoofAddAndRemoveProfile() async {
    let customProfile = TLSFingerprintProfile(
        name: "Custom Browser",
        tlsVersion: "TLSv1.3",
        cipherSuites: ["TLS_AES_128_GCM_SHA256"],
        extensions: [.serverName, .supportedVersions],
        namedGroups: [.x25519],
        signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
        alpnProtocols: ["h2"]
    )

    let spoof = TLSFingerprintSpoof()

    await spoof.addProfile(customProfile)
    var all = await spoof.getAllProfiles()
    let hasCustom = all.contains { $0.name == "Custom Browser" }
    #expect(hasCustom)

    // Remove it
    try await spoof.removeProfile(id: customProfile.id)
    all = await spoof.getAllProfiles()
    let noCustom = !all.contains { $0.name == "Custom Browser" }
    #expect(noCustom)
}

@Test func spoofComputeJA3() async {
    let spoof = TLSFingerprintSpoof()
    let chrome = BrowserFingerprints.chrome120macOS

    let ja3 = await spoof.computeJA3Hash(for: chrome)

    // JA3 should have the format: version,ciphers,extensions,curves,formats
    let parts = ja3.components(separatedBy: ",")
    #expect(parts.count == 5)

    // First part should be TLS version
    #expect(parts[0] == "771") // TLS 1.2/1.3

    // Last part should be point formats (0)
    #expect(parts[4] == "0")
}

@Test func spoofComputeJA4() async {
    let spoof = TLSFingerprintSpoof()
    let chrome = BrowserFingerprints.chrome120macOS

    let ja4 = await spoof.computeJA4String(for: chrome)

    // JA4 should start with version indicator
    #expect(ja4.first == "q" || ja4.first == "t")
}

@Test func spoofJA3DiffersBetweenProfiles() async {
    let spoof = TLSFingerprintSpoof()
    let chrome = BrowserFingerprints.chrome120macOS
    let firefox = BrowserFingerprints.firefox121macOS

    let ja3Chrome = await spoof.computeJA3Hash(for: chrome)
    let ja3Firefox = await spoof.computeJA3Hash(for: firefox)

    // Chrome and Firefox should have different JA3 hashes
    #expect(ja3Chrome != ja3Firefox)
}

@Test func spoofRemoveNonexistentProfileThrows() async {
    let spoof = TLSFingerprintSpoof()

    do {
        try await spoof.removeProfile(id: UUID())
        #expect(Bool(false), "Should have thrown")
    } catch {
        #expect(true)
    }
}
