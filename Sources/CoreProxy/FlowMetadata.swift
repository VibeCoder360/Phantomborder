// FlowMetadata.swift — Phantomborder CoreProxy
// Extract metadata from NEFlow for rule matching.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

import Foundation
import Network

#if canImport(NetworkExtension)
import NetworkExtension
#endif

// MARK: - FlowInfo

/// Unified representation of a network flow's metadata,
/// consumed by the firewall engine for rule evaluation.
public struct FlowInfo: Sendable, Equatable, Codable {
    /// Remote host (hostname or IP literal).
    public let remoteHost: String

    /// Remote port (0 if unavailable).
    public let remotePort: UInt16

    /// Local host (bind address).
    public let localHost: String

    /// Local port (0 if unavailable).
    public let localPort: UInt16

    /// Transport protocol.
    public let protocolType: FlowProtocol

    /// Monotonic timestamp of when this flow was observed.
    public let observedAt: Date

    /// Effective remote endpoint as an NWEndpoint (may be unresolved).
    public var remoteEndpoint: NWEndpoint {
        if let ipv4 = IPv4Address(remoteHost) {
            return NWEndpoint.hostPort(host: NWEndpoint.Host.ipv4(ipv4), port: NWEndpoint.Port(rawValue: remotePort) ?? 0)
        } else if let ipv6 = IPv6Address(remoteHost) {
            return NWEndpoint.hostPort(host: NWEndpoint.Host.ipv6(ipv6), port: NWEndpoint.Port(rawValue: remotePort) ?? 0)
        } else {
            return NWEndpoint.hostPort(host: NWEndpoint.Host(remoteHost), port: NWEndpoint.Port(rawValue: remotePort) ?? 0)
        }
    }

    public init(
        remoteHost: String,
        remotePort: UInt16,
        localHost: String,
        localPort: UInt16,
        protocolType: FlowProtocol,
        observedAt: Date = Date()
    ) {
        self.remoteHost = remoteHost
        self.remotePort = remotePort
        self.localHost = localHost
        self.localPort = localPort
        self.protocolType = protocolType
        self.observedAt = observedAt
    }
}

// MARK: - FlowProtocol

/// Transport protocol for a flow.
public enum FlowProtocol: String, Sendable, Equatable, Codable, CaseIterable {
    case tcp = "TCP"
    case udp = "UDP"
    case unknown = "UNKNOWN"
}

// MARK: - FlowMetadataExtractor

/// Extracts metadata from NEFlow objects into ``FlowInfo`` structs.
public enum FlowMetadataExtractor {

    // MARK: - NEFlow Extraction

#if canImport(NetworkExtension)

    /// Extract metadata from a generic NEFlow.
    ///
    /// Falls back to ``FlowInfo`` defaults if endpoint details are unavailable.
    @available(macOS 15.0, *)
    public static func extract(from flow: NEFlow) -> FlowInfo {
        let remote = flow.remoteEndpoint
        let local = flow.localEndpoint

        let (remoteHost, remotePort) = parseEndpoint(remote)
        let (localHost, localPort) = parseEndpoint(local)

        return FlowInfo(
            remoteHost: remoteHost,
            remotePort: remotePort,
            localHost: localHost,
            localPort: localPort,
            protocolType: .unknown,
            observedAt: Date()
        )
    }

    /// Extract metadata from a TCP flow.
    @available(macOS 15.0, *)
    public static func extract(from flow: NETCPFlow) -> FlowInfo {
        let remote = flow.remoteEndpoint
        let local = flow.localEndpoint

        let (remoteHost, remotePort) = parseEndpoint(remote)
        let (localHost, localPort) = parseEndpoint(local)

        return FlowInfo(
            remoteHost: remoteHost,
            remotePort: remotePort,
            localHost: localHost,
            localPort: localPort,
            protocolType: .tcp,
            observedAt: Date()
        )
    }

    /// Extract metadata from a UDP flow.
    @available(macOS 15.0, *)
    public static func extract(from flow: NEUDPFlow) -> FlowInfo {
        let remote = flow.remoteEndpoint
        let local = flow.localEndpoint

        let (remoteHost, remotePort) = parseEndpoint(remote)
        let (localHost, localPort) = parseEndpoint(local)

        return FlowInfo(
            remoteHost: remoteHost,
            remotePort: remotePort,
            localHost: localHost,
            localPort: localPort,
            protocolType: .udp,
            observedAt: Date()
        )
    }

#endif

    // MARK: - Internal Helpers

    /// Parse an NWEndpoint into (host: String, port: UInt16).
    ///
    /// Handles ``NWEndpoint/hostPort(_:_:)`` variants as well as
    /// fallback string representations.
    static func parseEndpoint(_ endpoint: NWEndpoint) -> (host: String, port: UInt16) {
        switch endpoint {
        case .hostPort(let host, let port):
            let hostString: String
            switch host {
            case .ipv4(let addr):
                hostString = addr.debugDescription
            case .ipv6(let addr):
                hostString = addr.debugDescription
            case .name(let hostname, _):
                hostString = hostname
            @unknown default:
                hostString = "0.0.0.0"
            }
            return (hostString, port.rawValue)
        default:
            // Fallback: try string-based parsing
            let description = String(describing: endpoint)
            return parseEndpointString(description)
        }
    }

    /// Best-effort parse of an endpoint description string.
    ///
    /// Expected format: "host:port" or just "host".
    static func parseEndpointString(_ string: String) -> (host: String, port: UInt16) {
        // Look for the last colon that precedes a numeric port
        if let lastColonRange = string.range(of: ":", options: .backwards) {
            let afterColon = string[string.index(after: lastColonRange.lowerBound)...]
            if let port = UInt16(String(afterColon)), port > 0 {
                let host = String(string[..<lastColonRange.lowerBound])
                    .trimmingCharacters(in: .whitespaces)
                return (host, port)
            }
        }
        return (string.trimmingCharacters(in: .whitespaces), 0)
    }
}
