// MenuBarContentView.swift
// Main menu bar popover content
// macOS 15.0+, Swift 6

import SwiftUI

struct MenuBarContentView: View {
    @Environment(AppState.self) private var appState

    var body: some View {
        VStack(spacing: 0) {
            // ── Quick Toggle Section ──
            QuickToggleSection()
                .padding(.top, 12)
                .padding(.horizontal, 16)

            Divider()
                .padding(.vertical, 8)

            // ── Status Panel ──
            StatusPanelSection()
                .padding(.horizontal, 16)

            Divider()
                .padding(.vertical, 8)

            // ── Rule Set Toggles ──
            RuleSetSection()
                .padding(.horizontal, 16)

            Divider()
                .padding(.vertical, 8)

            // ── Bottom Actions ──
            BottomActions()
                .padding(.horizontal, 16)
                .padding(.bottom, 12)
        }
        .frame(width: 320)
    }
}

// MARK: - Quick Toggle Section

struct QuickToggleSection: View {
    @Environment(AppState.self) private var appState

    var body: some View {
        HStack(spacing: 12) {
            // Status badge
            Circle()
                .fill(appState.statusColor)
                .frame(width: 12, height: 12)
                .overlay {
                    if appState.connectionStatus == .connecting {
                        ProgressView()
                            .scaleEffect(0.5)
                    }
                }

            VStack(alignment: .leading, spacing: 2) {
                Text("Phantomborder")
                    .font(.headline)
                Text(appState.statusText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            // Master toggle
            Toggle("", isOn: Bindable(appState).isEnabled)
                .toggleStyle(.switch)
                .tint(appState.statusColor)
                .onChange(of: appState.isEnabled) { oldValue, newValue in
                    if newValue {
                        appState.connectionStatus = .connecting
                    } else {
                        appState.connectionStatus = .disabled
                        appState.activeTunnel = "None"
                        appState.exitIdentity = "N/A"
                        appState.bandwidthUp = "0 B/s"
                        appState.bandwidthDown = "0 B/s"
                    }
                }
        }
    }
}

// MARK: - Status Panel Section

struct StatusPanelSection: View {
    @Environment(AppState.self) private var appState

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Status")
                .font(.caption)
                .foregroundStyle(.tertiary)
                .textCase(.uppercase)

            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 6) {
                GridRow {
                    Label("Tunnel", systemImage: "lock.shield")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(appState.activeTunnel)
                        .font(.caption)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                }

                GridRow {
                    Label("Exit ID", systemImage: "person.crop.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(appState.exitIdentity)
                        .font(.caption)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                }

                GridRow {
                    Label("Down", systemImage: "arrow.down.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(appState.bandwidthDown)
                        .font(.caption)
                        .monospacedDigit()
                }

                GridRow {
                    Label("Up", systemImage: "arrow.up.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(appState.bandwidthUp)
                        .font(.caption)
                        .monospacedDigit()
                }

                GridRow {
                    Label("Blocked", systemImage: "hand.raised")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text("\(appState.blockedCount)")
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundStyle(appState.blockedCount > 0 ? .red : .primary)
                }
            }
        }
    }
}

// MARK: - Rule Set Section

struct RuleSetSection: View {
    @Environment(AppState.self) private var appState

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Rule Sets")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .textCase(.uppercase)
                Spacer()
                Text("\(appState.ruleSets.filter(\.isEnabled).count)/\(appState.ruleSets.count) active")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }

            VStack(spacing: 4) {
                ForEach($appState.ruleSets) { $ruleSet in
                    RuleSetRow(ruleSet: $ruleSet)
                }
            }
        }
    }
}

struct RuleSetRow: View {
    @Binding var ruleSet: RuleSet

    var body: some View {
        HStack(spacing: 8) {
            Toggle("", isOn: $ruleSet.isEnabled)
                .toggleStyle(.checkbox)
                .tint(.accentColor)

            VStack(alignment: .leading, spacing: 0) {
                Text(ruleSet.name)
                    .font(.caption)
                    .foregroundStyle(.primary)
                Text(ruleSet.description)
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 2)
    }
}

// MARK: - Bottom Actions

struct BottomActions: View {
    @Environment(AppState.self) private var appState
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        HStack(spacing: 12) {
            // Settings button
            Button {
                openSettings()
            } label: {
                Label("Settings", systemImage: "gearshape")
                    .font(.caption)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Spacer()

            // Permission button (shown when not granted)
            if appState.permissionStatus != .granted {
                Button {
                    openNetworkExtensionSettings()
                } label: {
                    Label("Enable Extension", systemImage: "exclamationmark.shield")
                        .font(.caption)
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .controlSize(.small)
                .help("Open System Settings to approve the Network Extension")
            }

            // Quit button
            Button {
                NSApplication.shared.terminate(nil)
            } label: {
                Label("Quit", systemImage: "power")
                    .font(.caption)
            }
            .buttonStyle(.borderless)
            .keyboardShortcut("q")
        }
    }
}

// MARK: - Deep Link Helper

private func openNetworkExtensionSettings() {
    // Opens System Settings > Privacy & Security > Network Extensions
    let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_NetworkExtensions")!
    NSWorkspace.shared.open(url)
}
