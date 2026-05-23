// LeakDetector.swift — Phantomborder SecurityHardening
// Detects DNS leaks, WebRTC leaks, traffic bypasses, and header leaks.
//
// SPDX-License-Identifier: MIT

import Foundation
import CoreProxy

// MARK: - LeakDetector

/// Detects privacy leaks in the proxy chain.
///
/// The leak detector tracks:
/// - DNS queries that bypass the tunnel
/// - WebRTC ICE candidates that reveal the real IP
/// - Traffic connections that bypass the proxy
/// - HTTP headers that identify the proxy chain
@available(macOS 15.0, *)
public final class LeakDetector: Sendable {

    // MARK: - Leak Types

    public enum LeakType: String, Sendable, Codable {
        case dns             // DNS query sent outside tunnel
        case webrtc          // WebRTC ICE candidate revealing real IP
        case traffic         // Traffic bypassing proxy entirely
        case header          // Identifying headers not stripped
        case tlsFingerprint  // TLS fingerprint consistent across rotations
    }

    public struct LeakReport: Sendable {
        public let type: LeakType
        public let detail: String
        public let timestamp: Date
        public let severity: Severity

        public enum Severity: String, Sendable, Comparable {
            case low, medium, high, critical

            public static func < (lhs: Severity, rhs: Severity) -> Bool {
                switch (lhs, rhs) {
                case (.low, _): return rhs != .low
                case (.medium, _): return rhs == .high || rhs == .critical
                case (.high, _): return rhs == .critical
                case (.critical, _): return false
                }
            }
        }
    }

    // MARK: - State

    private var detectedLeaks: [LeakReport] = []
    private var tunneledDNSDomains: Set<String> = []
    private var realIP: String?
    private let lock = NSLock()

    public var leaks: [LeakReport] {
        lock.withLock { detectedLeaks }
    }

    public var hasCriticalLeaks: Bool {
        lock.withLock { detectedLeaks.contains { $0.severity == .critical } }
    }

    // MARK: - DNS Leak Detection

    /// Record a DNS query that was routed through the tunnel (safe).
    public func recordDNSTunnelQuery(domain: String) {
        lock.withLock { tunneledDNSDomains.insert(domain.lowercased()) }
    }

    /// Report a DNS query that was sent outside the tunnel (LEAK).
    public func reportDNSLeak(domain: String, leakedVia: String) {
        let report = LeakReport(
            type: .dns,
            detail: "DNS query for '\(domain)' sent via \(leakedVia) instead of tunnel",
            timestamp: Date(),
            severity: .critical
        )
        lock.withLock { detectedLeaks.append(report) }
    }

    /// Check if a domain's DNS was previously routed through tunnel.
    public func wasDNSTunneled(domain: String) -> Bool {
        lock.withLock { tunneledDNSDomains.contains(domain.lowercased()) }
    }

    // MARK: - WebRTC Leak Detection

    /// Set the user's real IP (obtained from a non-proxied source for comparison).
    public func setRealIP(_ ip: String) {
        lock.withLock { realIP = ip }
    }

    /// Check a WebRTC ICE candidate for IP leaks.
    /// Returns true if the candidate reveals the real IP.
    public func checkWebRTCCandidate(candidate: String) -> Bool {
        // Extract IP addresses from ICE candidate string
        // Format: "candidate:... <ip> <port> typ ..."
        let ipPattern = #"(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})"#
        guard let regex = try? NSRegularExpression(pattern: ipPattern),
              let match = regex.firstMatch(in: candidate, range: NSRange(candidate.startIndex..., in: candidate)),
              let range = Range(match.range(at: 1), in: candidate) else {
            return false
        }

        let ip = String(candidate[range])

        // Private/local IPs are not leaks
        if isPrivateIP(ip) { return false }

        // Check if this matches the real IP
        let storedRealIP = lock.withLock { realIP }
        if let storedRealIP, ip == storedRealIP {
            let report = LeakReport(
                type: .webrtc,
                detail: "WebRTC ICE candidate reveals real IP: \(ip) in '\(candidate)'",
                timestamp: Date(),
                severity: .critical
            )
            lock.withLock { detectedLeaks.append(report) }
            return true
        }

        return false
    }

    // MARK: - Traffic Leak Detection

    /// Check if a connection leaked traffic (was not proxied when it should be).
    /// Returns true if the connection bypassed the proxy (leak).
    public func checkTrafficLeak(connection: ConnectionInfo) -> Bool {
        // If the connection was proxied, no leak
        guard !connection.isProxied else { return false }

        // Determine leak type and severity based on connection characteristics
        let isDNS = connection.remotePort == 53
            || connection.transportProtocol.uppercased() == "UDP" && connection.remotePort == 53

        let type: LeakType = isDNS ? .dns : .traffic
        let severity: LeakReport.Severity = isDNS ? .high : .critical

        let report = LeakReport(
            type: type,
            detail: "Connection to \(connection.remoteEndpoint) bypassed proxy (\(connection.transportProtocol))",
            timestamp: Date(),
            severity: severity
        )
        lock.withLock { detectedLeaks.append(report) }
        return true
    }

    /// Verify that ALL observed connections were properly routed.
    public func verifyTrafficRouting(connections: [ConnectionInfo]) -> TrafficLeakResult {
        var leaks: [ConnectionInfo] = []
        var proxiedCount = 0

        for conn in connections {
            if conn.isProxied {
                proxiedCount += 1
            } else {
                leaks.append(conn)
            }
        }

        return TrafficLeakResult(
            totalFlows: connections.count,
            proxiedFlows: proxiedCount,
            blockedFlows: 0,
            directFlows: leaks.count,
            leakedFlows: leaks,
            isSecure: leaks.isEmpty
        )
    }

    public struct TrafficLeakResult: Sendable {
        public let totalFlows: Int
        public let proxiedFlows: Int
        public let blockedFlows: Int
        public let directFlows: Int
        public let leakedFlows: [ConnectionInfo]
        public let isSecure: Bool
    }

    // MARK: - Header Leak Detection

    /// Check HTTP headers for identifying information.
    public func checkHeaders(headers: [String: String]) -> [LeakReport] {
        var newLeaks: [LeakReport] = []

        let suspiciousHeaders: [(String, String)] = [
            ("X-Forwarded-For", "IP forwarding header present"),
            ("Via", "Proxy chain disclosed in Via header"),
            ("X-Real-IP", "Real IP exposed in header"),
        ]

        for (header, reason) in suspiciousHeaders {
            if headers.keys.contains(where: { $0.caseInsensitiveCompare(header) == .orderedSame }) {
                newLeaks.append(LeakReport(
                    type: .header,
                    detail: "\(reason): \(header)",
                    timestamp: Date(),
                    severity: .high
                ))
            }
        }

        lock.withLock { detectedLeaks.append(contentsOf: newLeaks) }
        return newLeaks
    }

    // MARK: - Report Generation

    /// Clear all detected leaks.
    public func clearLeaks() {
        lock.withLock { detectedLeaks.removeAll() }
    }

    /// Generate a summary report of all leaks found.
    public func generateReport() -> String {
        let snapshot = lock.withLock { detectedLeaks }
        guard !snapshot.isEmpty else { return "No leaks detected. All traffic is properly routed." }

        var report = "=== Phantomborder Leak Report ===\n"
        report += "Total leaks: \(snapshot.count)\n\n"

        let grouped = Dictionary(grouping: snapshot) { $0.type }
        for (type, typeLeaks) in grouped.sorted(by: { $0.key.rawValue < $1.key.rawValue }) {
            let criticals = typeLeaks.filter { $0.severity == .critical }.count
            report += "[\(type.rawValue)] \(typeLeaks.count) leak(s), \(criticals) critical\n"
            for leak in typeLeaks where leak.severity == .critical {
                report += "  CRITICAL: \(leak.detail)\n"
            }
            for leak in typeLeaks where leak.severity != .critical {
                report += "  \(leak.severity.rawValue): \(leak.detail)\n"
            }
        }

        return report
    }

    // MARK: - Utility

    private func isPrivateIP(_ ip: String) -> Bool {
        ip.hasPrefix("10.") || ip.hasPrefix("192.168.") ||
        ip.hasPrefix("172.16.") || ip.hasPrefix("172.17.") ||
        ip.hasPrefix("172.18.") || ip.hasPrefix("172.19.") ||
        ip.hasPrefix("172.2") || ip.hasPrefix("172.3") ||
        ip == "127.0.0.1" || ip.hasPrefix("169.254.")
    }
}
