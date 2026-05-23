// NetworkExtensionHelper.swift
// Utility for opening System Settings to approve Network Extensions
// macOS 15.0+, Swift 6

import AppKit

enum NetworkExtensionHelper {
    /// Opens System Settings > Privacy & Security > Network Extensions
    /// so the user can approve the Phantomborder system extension.
    static func openSystemSettings() {
        // Deep link to the Network Extensions privacy pane
        guard let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_NetworkExtensions") else {
            assertionFailure("Failed to construct System Settings URL")
            return
        }
        NSWorkspace.shared.open(url)
    }

    /// Fallback: opens main System Settings window if the deep link fails
    static func openSystemSettingsFallback() {
        guard let url = URL(string: "x-apple.systempreferences:") else { return }
        NSWorkspace.shared.open(url)
    }

    /// Opens the full System Settings app (macOS 13+ Ventura style)
    /// Use when the specific pane URL is not supported on older macOS.
    static func openFullSystemSettings() {
        guard let url = URL(string: "x-apple.systempreferences:com.apple.Preferences") else { return }
        NSWorkspace.shared.open(url)
    }
}
