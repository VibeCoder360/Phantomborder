// UI/MenuBarView.swift — Phantomborder
// SwiftUI menu-bar interface for the Phantomborder agent.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

import SwiftUI

@available(macOS 15.0, *)
public struct MenuBarView: View {
    @ObservedObject var state: AppState

    public init(state: AppState) {
        self.state = state
    }

    public var body: some View {
        Menu {
            Button(action: { state.toggleProxy() }) {
                Image(systemName: state.proxyEnabled ? "shield.fill" : "shield")
                Text(state.proxyEnabled ? "Disable Proxy" : "Enable Proxy")
            }

            Divider()

            Text("Tunnel: \(state.tunnelStatus)")
            Text("Connections: \(state.activeConnectionCount)")
            Text("Blocked: \(state.blockedFlowCount)")

            Divider()

            Menu("Firewall Rules") {
                if state.rules.isEmpty {
                    Text("No rules configured")
                        .foregroundColor(.secondary)
                }
                ForEach(state.rules) { rule in
                    Text("\(rule.name) — \(rule.action.rawValue)")
                }
            }

            Divider()

            Button("Quit Phantomborder") {
                NSApplication.shared.terminate(nil)
            }
        } label: {
            Image(systemName: state.proxyEnabled ? "shield.fill" : "shield")
                .symbolRenderingMode(.palette)
                .foregroundStyle(
                    state.proxyEnabled ? .green : .secondary,
                    .secondary
                )
        }
    }
}
