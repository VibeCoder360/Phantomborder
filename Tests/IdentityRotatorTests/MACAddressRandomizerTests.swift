// Tests for MACAddressRandomizer

import Testing
import Foundation
@testable import IdentityRotator
@testable import CoreProxy

// MARK: - MAC Generation Tests

@Test func macGeneratorRandomLocalFormat() async {
    let randomizer = MACAddressRandomizer(
        strategy: .randomLocal,
        shellExecutor: { _ in "" } // Stub shell
    )

    let mac1 = await randomizer.generateMAC(forInterface: "en0")
    let mac2 = await randomizer.generateMAC(forInterface: "en0")

    // Should be valid MAC format
    #expect(isValidMAC(mac1))
    #expect(isValidMAC(mac2))

    // Should have locally administered bit set (bit 1 of first byte)
    let firstByte1 = UInt8(mac1.prefix(2), radix: 16)!
    #expect(firstByte1 & 0x02 != 0) // Locally administered bit
    #expect(firstByte1 & 0x01 == 0) // Not multicast

    // Two random MACs should be different
    #expect(mac1 != mac2)
}

@Test func macGeneratorSequentialFormat() async {
    let randomizer = MACAddressRandomizer(
        strategy: .sequential,
        shellExecutor: { _ in "" }
    )

    let mac1 = await randomizer.generateMAC(forInterface: "en0")
    let mac2 = await randomizer.generateMAC(forInterface: "en0")

    #expect(isValidMAC(mac1))
    #expect(isValidMAC(mac2))
    #expect(mac1 != mac2)
    // Sequential should start with 02:XX
    #expect(mac1.hasPrefix("02:"))
}

@Test func macGeneratorFixedFormat() async {
    let fixedMAC = "AA:BB:CC:DD:EE:FF"
    let randomizer = MACAddressRandomizer(
        strategy: .fixed,
        fixedMAC: fixedMAC,
        shellExecutor: { _ in "" }
    )

    let mac = await randomizer.generateMAC(forInterface: "en0")
    #expect(mac == fixedMAC)
}

@Test func macSetFixedMACValidation() async {
    let randomizer = MACAddressRandomizer(shellExecutor: { _ in "" })

    // Valid MAC
    try await randomizer.setFixedMAC("AA:BB:CC:DD:EE:FF")
    let mac = await randomizer.generateMAC(forInterface: "en0")
    #expect(mac == "AA:BB:CC:DD:EE:FF")

    // Invalid MAC should throw
    do {
        try await randomizer.setFixedMAC("invalid")
        #expect(Bool(false), "Should have thrown for invalid MAC")
    } catch {
        #expect(true)
    }
}

// MARK: - NetworkInterface Tests

@Test func networkInterfaceCreation() async {
    let iface = NetworkInterface(
        id: "en0",
        displayName: "Wi-Fi",
        type: .wifi,
        currentMAC: "AA:BB:CC:DD:EE:FF",
        permanentMAC: "11:22:33:44:55:66",
        supportsRandomization: true
    )

    #expect(iface.id == "en0")
    #expect(iface.displayName == "Wi-Fi")
    #expect(iface.type == .wifi)
    #expect(iface.supportsRandomization == true)
}

// MARK: - Helper

private func isValidMAC(_ mac: String) -> Bool {
    let pattern = #"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$"#
    return mac.range(of: pattern, options: .regularExpression) != nil
}
