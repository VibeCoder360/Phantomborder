// IPMatcher.swift — Phantomborder FirewallEngine
// IP CIDR range matching with binary prefix table.

import Foundation

/// An IPv4 address.
public struct IPv4Address: Sendable, Equatable, Hashable, Codable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Parse "192.168.1.1" format.
    public init?(_ string: String) {
        let parts = string.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard let octet = UInt8(part), octet >= 0 else { return nil }
            value = (value &<< 8) | UInt32(octet)
        }
        self.rawValue = UInt32(bigEndian: value)
    }

    public var stringRepresentation: String {
        let bytes = [
            UInt8((rawValue >> 24) & 0xFF),
            UInt8((rawValue >> 16) & 0xFF),
            UInt8((rawValue >> 8) & 0xFF),
            UInt8(rawValue & 0xFF)
        ]
        return bytes.map(String.init).joined(separator: ".")
    }
}

/// An IPv6 address (128-bit).
public struct IPv6Address: Sendable, Equatable, Hashable, Codable {
    public let high: UInt64
    public let low: UInt64

    public init(high: UInt64, low: UInt64) {
        self.high = high
        self.low = low
    }

    /// Parse IPv6 address string.
    public init?(_ string: String) {
        var s = string
        // Handle :: expansion
        if s.contains("::") {
            let parts = s.split(separator: "::", maxSplits: 1)
            let leftParts = parts.count > 0 ? parts[0].split(separator: ":", omittingEmptySubsequences: true) : []
            let rightParts = parts.count > 1 ? parts[1].split(separator: ":", omittingEmptySubsequences: true) : []
            let missing = 8 - leftParts.count - rightParts.count
            var allParts = leftParts.map { String($0) }
            for _ in 0..<max(0, missing) { allParts.append("0") }
            allParts.append(contentsOf: rightParts.map { String($0) })
            s = allParts.joined(separator: ":")
        }

        let groups = s.split(separator: ":", omittingEmptySubsequences: true)
        guard groups.count == 8 else { return nil }

        var h: UInt64 = 0
        for i in 0..<4 {
            guard let val = UInt64(groups[i], radix: 16) else { return nil }
            h = (h &<< 16) | val
        }
        var l: UInt64 = 0
        for i in 4..<8 {
            guard let val = UInt64(groups[i], radix: 16) else { return nil }
            l = (l &<< 16) | val
        }
        self.high = h
        self.low = l
    }

    /// Check if this is an IPv4-mapped IPv6 address (::ffff:x.x.x.x).
    public var isIPv4Mapped: Bool {
        high == 0x0000_0000_0000_0000 &&
        (low >> 32) == 0x0000_0000_FFFF_0000
    }

    /// Extract IPv4 address if this is IPv4-mapped.
    public var mappedIPv4: IPv4Address? {
        guard isIPv4Mapped else { return nil }
        return IPv4Address(rawValue: UInt32(truncatingIfNeeded: low))
    }
}

/// A CIDR range for IPv4 or IPv6.
public enum CIDRRange: Sendable, Equatable, Hashable, Codable {
    case ipv4(base: IPv4Address, prefixLength: UInt8)
    case ipv6(base: IPv6Address, prefixLength: UInt8)

    /// Parse "192.168.1.0/24" or "2001:db8::/32".
    public init?(_ string: String) {
        let parts = string.split(separator: "/", maxSplits: 1)
        guard parts.count == 2,
              let prefixLen = UInt8(parts[1]) else { return nil }

        let addr = String(parts[0])
        if addr.contains(":") {
            guard let v6 = IPv6Address(addr), prefixLen <= 128 else { return nil }
            self = .ipv6(base: v6, prefixLength: prefixLen)
        } else {
            guard let v4 = IPv4Address(addr), prefixLen <= 32 else { return nil }
            self = .ipv4(base: v4, prefixLength: prefixLen)
        }
    }

    /// Check if an IP address is within this CIDR range.
    public func contains(ip: String) -> Bool {
        if ip.contains(":") {
            guard let addr = IPv6Address(ip) else { return false }
            return containsIPv6(addr)
        } else {
            guard let addr = IPv4Address(ip) else { return false }
            return containsIPv4(addr)
        }
    }

    public func containsIPv4(_ addr: IPv4Address) -> Bool {
        switch self {
        case .ipv4(let base, let prefixLen):
            if prefixLen == 0 { return true }
            if prefixLen == 32 { return addr == base }
            let mask = UInt32.max &<< (32 - prefixLen)
            return (addr.rawValue & mask) == (base.rawValue & mask)
        case .ipv6(let base, let prefixLen):
            guard let mapped = IPv6Address(high: 0, low: UInt64(0x0000_0000_FFFF_0000) | UInt64(addr.rawValue)) else { return false }
            return containsIPv6(mapped)
        }
    }

    public func containsIPv6(_ addr: IPv6Address) -> Bool {
        switch self {
        case .ipv6(let base, let prefixLen):
            if prefixLen == 0 { return true }
            if prefixLen == 128 { return addr == base }
            if prefixLen <= 64 {
                let mask = UInt64.max &<< (64 - prefixLen)
                return (addr.high & mask) == (base.high & mask)
            } else {
                let highMask: UInt64 = .max
                let lowBits = prefixLen - 64
                let lowMask = UInt64.max &<< (64 - lowBits)
                return (addr.high & highMask) == (base.high & highMask) &&
                       (addr.low & lowMask) == (base.low & lowMask)
            }
        case .ipv4(let base, _):
            guard let mapped = addr.mappedIPv4 else { return false }
            return containsIPv4(mapped)
        }
    }
}

/// Synchronous IP CIDR matcher for use in evaluation paths.
public struct IPMatcherSync: Sendable {
    private struct Entry: Sendable {
        let cidr: CIDRRange
        let ruleId: UUID
        let action: RuleAction
        let priority: Int
    }

    private var entries: [Entry] = []

    public init() {}

    public mutating func add(rule: FirewallRule) {
        guard case .ipRange(let spec) = rule.type,
              let cidr = CIDRRange(spec.cidr) else { return }
        entries.append(Entry(
            cidr: cidr,
            ruleId: rule.id,
            action: rule.action,
            priority: rule.priority.rawValue
        ))
        // Keep sorted by priority for faster best-match search
        entries.sort { $0.priority < $1.priority }
    }

    public mutating func remove(id: UUID) {
        entries.removeAll { $0.ruleId == id }
    }

    /// Evaluate an IP against all registered CIDR ranges.
    public func evaluate(ip: String) -> (action: RuleAction, priority: Int, ruleId: UUID)? {
        // Already sorted by priority — first match wins
        for entry in entries {
            if entry.cidr.contains(ip: ip) {
                return (action: entry.action, priority: entry.priority, ruleId: entry.ruleId)
            }
        }
        return nil
    }
}
