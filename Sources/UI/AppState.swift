// UI/AppState.swift — Phantomborder
// Shared observable state for the menu-bar UI.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

import SwiftUI
import CoreProxy
import FirewallEngine

/// Central observable state for the Phantomborder menu-bar agent.
@available(macOS 15.0, *)
@MainActor
public final class AppState: ObservableObject {

    // MARK: - Published State

    /// Whether the proxy is currently active.
    @Published public var proxyEnabled: Bool = false

    /// Current tunnel connection status.
    @Published public var tunnelStatus: String = "Disconnected"

    /// Number of active proxied connections.
    @Published public var activeConnectionCount: Int = 0

    /// Number of blocked flows since proxy started.
    @Published public var blockedFlowCount: Int = 0

    /// The provider configuration being edited.
    @Published public var config: ProviderConfig = ProviderConfig()

    /// Current firewall rules.
    @Published public var rules: [FirewallRule] = []

    // MARK: - Config Store

    private let configStore = ProviderConfigStore()

    // MARK: - Initialization

    public init() {}

    // MARK: - Actions

    /// Toggle the proxy on/off by updating the shared config.
    public func toggleProxy() {
        config.proxyEnabled.toggle()
        config.generation += 1
        saveConfig()
    }

    /// Save the current config to the shared container for the extension to pick up.
    public func saveConfig() {
        configStore.saveConfig(config)
    }

    /// Load the latest config from the shared container.
    public func loadConfig() {
        config = configStore.loadConfig()
    }

    /// Add a firewall rule and persist.
    public func addRule(_ rule: FirewallRule) {
        rules.append(rule)
        rules.sort { $0.priority < $1.priority }
        config.blockRules = rules.map { r in
            TrafficRule(name: r.name, hostPattern: r.remoteHost)
        }
        config.generation += 1
        saveConfig()
    }

    /// Remove a firewall rule by ID.
    public func removeRule(id: UUID) {
        rules.removeAll { $0.id == id }
        config.blockRules = rules.map { r in
            TrafficRule(name: r.name, hostPattern: r.remoteHost)
        }
        config.generation += 1
        saveConfig()
    }
}
