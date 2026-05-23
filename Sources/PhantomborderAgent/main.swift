// PhantomborderAgent/main.swift — Phantomborder
// Menu-bar agent application entry point.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

import SwiftUI
import UI

// Configure as a menu-bar agent (no dock icon, no main window)
final class AppDelegate: NSObject, NSApplicationDelegate {
    var statusItem: NSStatusItem?
    var state: AppState?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let state = AppState()
        self.state = state

        // Create the menu bar status item
        let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.statusItem = statusItem

        // Set up SwiftUI hosting
        if let button = statusItem.button {
            let hostingView = NSHostingView(rootView: MenuBarView(state: state))
            hostingView.frame = NSRect(x: 0, y: 0, width: 28, height: 22)
            button.addSubview(hostingView)
            button.frame = hostingView.frame
        }

        // Load existing config
        state.loadConfig()
    }
}

// Create the application and set up the delegate
let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory) // LSUIElement behavior
app.run()
