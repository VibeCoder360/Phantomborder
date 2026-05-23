// MACAddressRandomizer.swift — Hooks for MAC address randomization
// Provides the interface for rotating Wi-Fi MAC addresses to complement network identity rotation

import Foundation
import CoreProxy

/// Errors for MAC address operations
public enum MACAddressError: Error, Sendable, LocalizedError {
    case interfaceNotFound(name: String)
    case randomizationFailed(interface: String, reason: String)
    case notSupported // macOS may restrict MAC randomization
    case permissionDenied

    public var errorDescription: String? {
        switch self {
        case .interfaceNotFound(let name):
            return "Network interface not found: \(name)"
        case .randomizationFailed(let iface, let reason):
            return "MAC randomization failed for \(iface): \(reason)"
        case .notSupported:
            return "MAC address randomization is not supported on this system"
        case .permissionDenied:
            return "Permission denied: requires root/admin access for MAC randomization"
        }
    }
}

/// Represents a network interface
public struct NetworkInterface: Sendable, Codable, Identifiable {
    public let id: String           // BSD name (e.g., "en0")
    public let displayName: String  // Human-readable name (e.g., "Wi-Fi")
    public let type: InterfaceType
    public let currentMAC: String?
    public let permanentMAC: String?
    public var supportsRandomization: Bool

    public init(
        id: String,
        displayName: String,
        type: InterfaceType,
        currentMAC: String? = nil,
        permanentMAC: String? = nil,
        supportsRandomization: Bool = true
    ) {
        self.id = id
        self.displayName = displayName
        self.type = type
        self.currentMAC = currentMAC
        self.permanentMAC = permanentMAC
        self.supportsRandomization = supportsRandomization
    }

    public enum InterfaceType: String, Sendable, Codable {
        case wifi = "wifi"
        case ethernet = "ethernet"
        case cellular = "cellular"
        case virtual = "virtual"
        case loopback = "loopback"
        case unknown = "unknown"
    }
}

/// MAC address generation strategy
public enum MACGenerationStrategy: String, Sendable, Codable {
    /// Random MAC with locally administered bit set (bit 1 of first byte = 1)
    case randomLocal
    /// Random MAC with multicast bit set
    case randomMulticast
    /// Sequential MAC addresses (useful for testing)
    case sequential
    /// Use a predefined MAC address
    case fixed
}

/// Manages MAC address randomization hooks
public actor MACAddressRandomizer: Sendable {
    // MARK: - State

    /// Whether MAC randomization is enabled
    public private(set) var isEnabled: Bool

    /// Generation strategy
    private var strategy: MACGenerationStrategy

    /// Fixed MAC address (used when strategy is .fixed)
    private var fixedMAC: String?

    /// Sequential counter
    private var sequentialCounter: UInt32 = 1

    /// Original MAC addresses (before randomization) for restoration
    private var originalMACs: [String: String] = [:]

    /// Currently randomized MACs
    private var randomizedMACs: [String: String] = [:]

    /// Interfaces that have been randomized
    private var randomizedInterfaces: Set<String>

    /// Callback factory for system commands (injectable for testing)
    private var shellExecutor: (@Sendable (String) async throws -> String)?

    /// Statistics
    private var randomizationCount: Int = 0

    // MARK: - Init

    public init(
        isEnabled: Bool = false,
        strategy: MACGenerationStrategy = .randomLocal,
        fixedMAC: String? = nil,
        shellExecutor: (@Sendable (String) async throws -> String)? = nil
    ) {
        self.isEnabled = isEnabled
        self.strategy = strategy
        self.fixedMAC = fixedMAC
        self.shellExecutor = shellExecutor
        self.randomizedInterfaces = []
    }

    // MARK: - Configuration

    /// Enable or disable MAC randomization
    public func setEnabled(_ enabled: Bool) {
        isEnabled = enabled
    }

    /// Set the generation strategy
    public func setStrategy(_ strategy: MACGenerationStrategy) {
        self.strategy = strategy
    }

    /// Set a fixed MAC address
    public func setFixedMAC(_ mac: String) throws {
        guard isValidMAC(mac) else {
            throw MACAddressError.randomizationFailed(interface: "*", reason: "Invalid MAC address format")
        }
        self.fixedMAC = mac
        self.strategy = .fixed
    }

    /// Set shell executor (for dependency injection in tests)
    public func setShellExecutor(_ executor: @escaping @Sendable (String) async throws -> String) {
        self.shellExecutor = executor
    }

    // MARK: - MAC Generation

    /// Generate a new random MAC address
    public func generateMAC(forInterface interfaceID: String) -> String {
        switch strategy {
        case .randomLocal:
            return generateRandomLocalMAC()
        case .randomMulticast:
            return generateRandomMulticastMAC()
        case .sequential:
            return generateSequentialMAC()
        case .fixed:
            return fixedMAC ?? generateRandomLocalMAC()
        }
    }

    // MARK: - Randomization

    /// Randomize the MAC address for a specific interface
    /// Note: This requires root/admin privileges on macOS
    public func randomizeInterface(_ interfaceID: String) async throws -> String {
        guard isEnabled else {
            throw MACAddressError.notSupported
        }

        // Save original MAC if not already saved
        if originalMACs[interfaceID] == nil {
            let current = try await getMACAddress(interface: interfaceID)
            originalMACs[interfaceID] = current
        }

        // Generate new MAC
        let newMAC = generateMAC(forInterface: interfaceID)

        // Apply the new MAC
        try await setMACAddress(interface: interfaceID, mac: newMAC)

        // Track state
        randomizedMACs[interfaceID] = newMAC
        randomizedInterfaces.insert(interfaceID)
        randomizationCount += 1

        return newMAC
    }

    /// Restore the original MAC address for an interface
    public func restoreInterface(_ interfaceID: String) async throws {
        guard let originalMAC = originalMACs[interfaceID] else {
            return // Nothing to restore
        }

        try await setMACAddress(interface: interfaceID, mac: originalMAC)
        randomizedMACs.removeValue(forKey: interfaceID)
        randomizedInterfaces.remove(interfaceID)
    }

    /// Restore all interfaces to their original MAC addresses
    public func restoreAll() async throws {
        for interfaceID in randomizedInterfaces {
            try await restoreInterface(interfaceID)
        }
    }

    /// Get the list of randomized interfaces
    public func getRandomizedInterfaces() -> Set<String> {
        return randomizedInterfaces
    }

    /// Get the current (possibly randomized) MAC for an interface
    public func getCurrentMAC(for interfaceID: String) -> String? {
        return randomizedMACs[interfaceID]
    }

    /// Get randomization count
    public func getRandomizationCount() -> Int {
        return randomizationCount
    }

    // MARK: - Interface Discovery

    /// Get all network interfaces
    public func getInterfaces() async throws -> [NetworkInterface] {
        // Use ifconfig or networksetup to enumerate interfaces
        let output = try await executeShell("ifconfig -l")

        let interfaceNames = output.split(separator: " ").map(String.init)

        var interfaces: [NetworkInterface] = []

        for name in interfaceNames {
            // Get details for each interface
            let details = try? await executeShell("ifconfig \(name)")

            let isWiFi = details?.contains("ether") == true && name.hasPrefix("en")
            let isLoopback = name == "lo0"

            var macAddress: String?
            if let details = details {
                // Parse MAC address from "ether xx:xx:xx:xx:xx:xx"
                if let etherRange = details.range(of: "ether ") {
                    let afterEther = details[etherRange.upperBound...]
                    let mac = afterEther.prefix(17)
                    macAddress = String(mac)
                }
            }

            let type: NetworkInterface.InterfaceType
            if isLoopback {
                type = .loopback
            } else if isWiFi {
                type = .wifi
            } else if name.hasPrefix("en") {
                type = .ethernet
            } else if name.hasPrefix("utun") {
                type = .virtual
            } else {
                type = .unknown
            }

            interfaces.append(NetworkInterface(
                id: name,
                displayName: name,
                type: type,
                currentMAC: macAddress,
                supportsRandomization: isWiFi || name.hasPrefix("en")
            ))
        }

        return interfaces
    }

    // MARK: - Internal

    private func getMACAddress(interface: String) async throws -> String {
        let output = try await executeShell("ifconfig \(interface)")
        // Parse "ether xx:xx:xx:xx:xx:xx"
        guard let etherRange = output.range(of: "ether ") else {
            throw MACAddressError.interfaceNotFound(name: interface)
        }
        let afterEther = output[etherRange.upperBound...]
        return String(afterEther.prefix(17))
    }

    private func setMACAddress(interface: String, mac: String) async throws {
        // Use ifconfig to set MAC address
        // Note: This requires root privileges on macOS
        // Real implementation would use a privileged helper tool
        let _ = try await executeShell("sudo ifconfig \(interface) ether \(mac)")
    }

    private func executeShell(_ command: String) async throws -> String {
        if let executor = shellExecutor {
            return try await executor(command)
        }

        // Default: use Process (would need entitlements in production)
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", command]
        process.standardOutput = pipe
        try process.run()
        process.waitUntilExit()

        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        return String(data: data, encoding: .utf8) ?? ""
    }

    // MARK: - MAC Generation

    /// Generate a random MAC with locally administered bit set
    /// Bit 1 of the first octet = 1 (locally administered)
    /// Bit 0 of the first octet = 0 (unicast)
    private func generateRandomLocalMAC() -> String {
        var bytes = [UInt8](repeating: 0, count: 6)
        // Fill with random bytes
        for i in 0..<6 {
            bytes[i] = UInt8.random(in: 0x00...0xFF)
        }
        // Set locally administered bit (bit 1 of first byte)
        bytes[0] = (bytes[0] | 0x02) & 0xFE
        return formatMAC(bytes)
    }

    /// Generate a random MAC with multicast bit set
    /// Bit 0 of the first octet = 1 (multicast)
    private func generateRandomMulticastMAC() -> String {
        var bytes = [UInt8](repeating: 0, count: 6)
        for i in 0..<6 {
            bytes[i] = UInt8.random(in: 0x00...0xFF)
        }
        bytes[0] = bytes[0] | 0x01
        return formatMAC(bytes)
    }

    /// Generate a sequential MAC
    private func generateSequentialMAC() -> String {
        var bytes = [UInt8](repeating: 0, count: 6)
        bytes[0] = 0x02 // Locally administered
        let count = sequentialCounter
        bytes[1] = UInt8((count >> 24) & 0xFF)
        bytes[2] = UInt8((count >> 16) & 0xFF)
        bytes[3] = UInt8((count >> 8) & 0xFF)
        bytes[4] = UInt8(count & 0xFF)
        bytes[5] = 0x00
        sequentialCounter += 1
        return formatMAC(bytes)
    }

    private func formatMAC(_ bytes: [UInt8]) -> String {
        return bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    private func isValidMAC(_ mac: String) -> Bool {
        let pattern = #"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$"#
        return mac.range(of: pattern, options: .regularExpression) != nil
    }
}
