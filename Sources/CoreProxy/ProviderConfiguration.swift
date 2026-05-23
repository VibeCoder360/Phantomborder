// ProviderConfiguration.swift — Phantomborder CoreProxy
// Config communication between main app and extension via shared app group container.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

import Foundation

// MARK: - ProviderConfig

/// Serializable configuration consumed by the proxy provider extension.
///
/// The main app writes this to the shared container; the extension reads it
/// on ``startProxy`` and optionally watches for live changes.
public struct ProviderConfig: Codable, Sendable, Equatable {
    /// Whether the transparent proxy is enabled.
    public var proxyEnabled: Bool

    /// Optional remote tunnel endpoint (host:port). When nil, traffic
    /// that isn't explicitly blocked or proxied goes direct.
    public var tunnelEndpoint: TunnelEndpoint?

    /// Identity / certificate settings for the tunnel connection.
    public var identitySettings: IdentitySettings?

    /// Per-host rules for blocking traffic.
    public var blockRules: [TrafficRule]?

    /// Per-host rules for proxying traffic through the tunnel.
    public var proxyRules: [TrafficRule]?

    /// Logging verbosity.
    public var logLevel: LogLevel

    /// Configuration generation counter — bumped by the main app each time
    /// it writes a new config. Used by the extension to detect changes.
    public var generation: UInt64

    /// Version of this config schema for future migration.
    public var schemaVersion: Int

    public init(
        proxyEnabled: Bool = true,
        tunnelEndpoint: TunnelEndpoint? = nil,
        identitySettings: IdentitySettings? = nil,
        blockRules: [TrafficRule]? = nil,
        proxyRules: [TrafficRule]? = nil,
        logLevel: LogLevel = .info,
        generation: UInt64 = 0,
        schemaVersion: Int = 1
    ) {
        self.proxyEnabled = proxyEnabled
        self.tunnelEndpoint = tunnelEndpoint
        self.identitySettings = identitySettings
        self.blockRules = blockRules
        self.proxyRules = proxyRules
        self.logLevel = logLevel
        self.generation = generation
        self.schemaVersion = schemaVersion
    }
}

// MARK: - Supporting Types

/// Remote tunnel endpoint description.
public struct TunnelEndpoint: Codable, Sendable, Equatable, Hashable {
    /// Host (DNS name or IP literal).
    public var host: String

    /// Port number.
    public var port: UInt16

    /// Transport protocol for the tunnel (default: TCP).
    public var transport: FlowProtocol

    /// Whether TLS is required for the tunnel connection.
    public var usesTLS: Bool

    /// Optional SNI hostname (defaults to host if nil).
    public var sniHostname: String?

    public init(
        host: String,
        port: UInt16,
        transport: FlowProtocol = .tcp,
        usesTLS: Bool = false,
        sniHostname: String? = nil
    ) {
        self.host = host
        self.port = port
        self.transport = transport
        self.usesTLS = usesTLS
        self.sniHostname = sniHostname
    }
}

/// Identity / TLS client certificate settings.
public struct IdentitySettings: Codable, Sendable, Equatable {
    /// Label of the identity certificate in the Keychain.
    public var keychainLabel: String

    /// Optional passphrase (stored in Keychain; this is a reference, not the raw value).
    public var passphraseReference: String?

    public init(keychainLabel: String, passphraseReference: String? = nil) {
        self.keychainLabel = keychainLabel
        self.passphraseReference = passphraseReference
    }
}

/// A user-defined traffic rule for matching flows.
public struct TrafficRule: Codable, Sendable, Equatable, Identifiable {
    public var id: UUID
    public var name: String

    /// Host pattern to match (supports wildcard prefix "*." and prefix+suffix "*xxx*").
    public var hostPattern: String?

    /// Port range filter (inclusive).
    public var portRange: ClosedRange<UInt16>?

    /// Protocol filter (nil = any).
    public var protocolType: FlowProtocol?

    /// If this is a proxy rule and the traffic should go to a different endpoint.
    public var endpointOverride: String?

    /// Whether this rule is enabled.
    public var enabled: Bool

    public init(
        id: UUID = UUID(),
        name: String,
        hostPattern: String? = nil,
        portRange: ClosedRange<UInt16>? = nil,
        protocolType: FlowProtocol? = nil,
        endpointOverride: String? = nil,
        enabled: Bool = true
    ) {
        self.id = id
        self.name = name
        self.hostPattern = hostPattern
        self.portRange = portRange
        self.protocolType = protocolType
        self.endpointOverride = endpointOverride
        self.enabled = enabled
    }
}

/// Log verbosity level.
public enum LogLevel: String, Codable, Sendable, Equatable, CaseIterable {
    case off = "off"
    case error = "error"
    case warn = "warn"
    case info = "info"
    case debug = "debug"
    case trace = "trace"
}

// MARK: - ProviderConfigStore

/// Reads and writes ``ProviderConfig`` to the shared app group container.
///
/// Thread safety: all mutating operations are serialized onto an internal
/// dispatch queue. Reads may happen concurrently.
@available(macOS 15.0, *)
public final class ProviderConfigStore: Sendable {

    // MARK: - Constants

    /// App group identifier shared between the main app and the extension.
    public static let appGroupIdentifier = "group.com.phantomborder.shared"

    /// Filename inside the shared container.
    private static let configFileName = "proxy-config.json"

    // MARK: - Properties

    /// Queue for serializing file access.
    private let accessQueue = DispatchQueue(label: "com.phantomborder.configstore", qos: .utility)

    /// URL of the configuration file in the shared container.
    private let configURL: URL

    /// Dispatch source monitoring the config file for external changes.
    private var fileMonitorSource: DispatchSourceFileSystemObject?

    /// Callback invoked when a config file change is detected.
    public var onConfigChanged: (@Sendable (ProviderConfig) -> Void)?

    /// Currently loaded config (cached in memory).
    private var cachedConfig: ProviderConfig?

    // MARK: - Initialization

    public init() {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupIdentifier
        ) else {
            fatalError(
                "[Phantomborder] Cannot access shared app group container. "
                + "Ensure '\(Self.appGroupIdentifier)' is configured in entitlements."
            )
        }
        self.configURL = containerURL.appendingPathComponent(Self.configFileName)
    }

    deinit {
        stopMonitoring()
    }

    // MARK: - Load

    /// Read the current config from the shared container.
    ///
    /// Returns a default ``ProviderConfig`` if the file does not yet exist.
    public func loadConfig() -> ProviderConfig {
        accessQueue.sync {
            return _loadConfig()
        }
    }

    private func _loadConfig() -> ProviderConfig {
        let fm = FileManager.default

        guard fm.fileExists(atPath: configURL.path) else {
            let defaultConfig = ProviderConfig()
            cachedConfig = defaultConfig
            return defaultConfig
        }

        var readingError: NSError?
        var data: Data?
        let coordinator = NSFileCoordinator()

        coordinator.coordinate(
            readingItemAt: configURL,
            options: .forReading,
            error: &readingError
        ) { (coordinatedURL) in
            data = try? Data(contentsOf: coordinatedURL)
        }

        if let error = readingError {
            print("[Phantomborder] Config read coordination error: \(error)")
            let fallback = cachedConfig ?? ProviderConfig()
            return fallback
        }

        guard let data = data else {
            return cachedConfig ?? ProviderConfig()
        }

        do {
            let config = try JSONDecoder().decode(ProviderConfig.self, from: data)
            cachedConfig = config
            return config
        } catch {
            print("[Phantomborder] Config decode error: \(error)")
            return cachedConfig ?? ProviderConfig()
        }
    }

    // MARK: - Save

    /// Write a new config to the shared container.
    ///
    /// Uses `NSFileCoordinator` to avoid corrupting the file during
    /// concurrent access from the main app and extension.
    public func saveConfig(_ config: ProviderConfig) {
        accessQueue.sync {
            _saveConfig(config)
        }
    }

    private func _saveConfig(_ config: ProviderConfig) {
        do {
            let data = try JSONEncoder().encode(config)

            var writingError: NSError?
            let coordinator = NSFileCoordinator()

            // Ensure the container directory exists
            let directory = configURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)

            coordinator.coordinate(
                writingItemAt: configURL,
                options: .forWriting,
                error: &writingError
            ) { (coordinatedURL) in
                do {
                    try data.write(to: coordinatedURL, options: .atomic)
                } catch {
                    print("[Phantomborder] Config write error: \(error)")
                }
            }

            if let error = writingError {
                print("[Phantomborder] Config write coordination error: \(error)")
            } else {
                cachedConfig = config
            }
        } catch {
            print("[Phantomborder] Config encode error: \(error)")
        }
    }

    // MARK: - File Change Monitoring

    /// Start monitoring the config file for external changes.
    ///
    /// When the main app updates the file, the extension's monitor detects
    /// the change and invokes ``onConfigChanged``.
    public func startMonitoring() {
        stopMonitoring()

        let fm = FileManager.default

        // Create the file if it doesn't exist so we can watch it
        if !fm.fileExists(atPath: configURL.path) {
            fm.createFile(atPath: configURL.path, contents: nil)
        }

        let fileDescriptor = open(configURL.path, O_EVTONLY)
        guard fileDescriptor >= 0 else {
            print("[Phantomborder] Cannot open config file for monitoring: \(errno)")
            return
        }

        let source = dispatch_source_create(
            DISPATCH_SOURCE_TYPE_VNODE,
            UInt(fileDescriptor),
            DISPATCH_VNODE_WRITE | DISPATCH_VNODE_RENAME | DISPATCH_VNODE_DELETE,
            accessQueue
        )

        guard let source = source else {
            close(fileDescriptor)
            print("[Phantomborder] Cannot create dispatch source for config monitoring")
            return
        }

        // Store file descriptor so we can close it on cancel
        dispatch_source_set_cancel_handler(source) {
            close(fileDescriptor)
        }

        dispatch_source_set_event_handler(source) { [weak self] in
            guard let self = self else { return }

            // A small delay to coalesce rapid writes
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.1) {
                let newConfig = self.loadConfig()
                // Only notify if the config actually changed
                if let old = self.cachedConfig, old == newConfig {
                    return
                }
                self.onConfigChanged?(newConfig)
            }
        }

        fileMonitorSource = source
        dispatch_resume(source)

        print("[Phantomborder] Config file monitoring started")
    }

    /// Stop monitoring the config file.
    public func stopMonitoring() {
        if let source = fileMonitorSource {
            dispatch_source_cancel(source)
            fileMonitorSource = nil
            print("[Phantomborder] Config file monitoring stopped")
        }
    }
}
