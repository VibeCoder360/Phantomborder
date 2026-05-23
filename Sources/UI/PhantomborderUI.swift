// PhantomborderUI.swift
// Main menu-bar app entry point
// macOS 15.0+, Swift 6

import SwiftUI
import SwiftData

// MARK: - App Entry Point

@main
struct PhantomborderApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate

    var sharedModelContainer: ModelContainer = {
        let schema = Schema([
            ProxySettings.self,
            FirewallRule.self,
            RotationSchedule.self,
        ])
        let config = ModelConfiguration(
            schema: schema,
            isStoredInMemoryOnly: false
        )
        do {
            return try ModelContainer(for: schema, configurations: [config])
        } catch {
            fatalError("Could not create ModelContainer: \(error)")
        }
    }()

    var body: some Scene {
        MenuBarExtra {
            MenuBarContentView()
                .environment(appDelegate.appState)
        } label: {
            HStack(spacing: 0) {
                // Dynamic status icon based on app state
                Image(systemName: appState.statusIconName)
                    .symbolRenderingMode(.palette)
                    .foregroundStyle(appState.statusColor, .secondary)
                    .font(.system(size: 14, weight: .semibold))
            }
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsWindow()
                .environment(appDelegate.appState)
                .modelContainer(sharedModelContainer)
        }

        Window("Phantomborder Onboarding", id: "onboarding") {
            if appDelegate.appState.showOnboarding {
                OnboardingView()
                    .environment(appDelegate.appState)
            }
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentSize)
        .defaultPosition(.center)
    }
}

// MARK: - App Delegate

final class AppDelegate: NSObject, NSApplicationDelegate {
    let appState = AppState()

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Check first launch
        let isFirstLaunch = UserDefaults.standard.bool(forKey: "hasLaunchedBefore") == false
        appState.isFirstLaunch = isFirstLaunch

        if isFirstLaunch {
            appState.showOnboarding = true
            UserDefaults.standard.set(true, forKey: "hasLaunchedBefore")
        }

        // Check NetworkExtension permission status
        checkNetworkExtensionPermission()
    }

    private func checkNetworkExtensionPermission() {
        // NetworkExtension permissions are checked at runtime when
        // the system extension is loaded. We poll the state to update UI.
        appState.permissionStatus = .pending
    }
}

// MARK: - App State (Observable)

@Observable
final class AppState {
    // Core toggle
    var isEnabled: Bool = false

    // Status indicators
    var connectionStatus: ConnectionStatus = .disabled
    var activeTunnel: String = "None"
    var exitIdentity: String = "N/A"
    var bandwidthUp: String = "0 B/s"
    var bandwidthDown: String = "0 B/s"
    var blockedCount: Int = 0

    // Rule sets
    var ruleSets: [RuleSet] = RuleSet.presets

    // Permission state
    var permissionStatus: PermissionStatus = .pending
    var showOnboarding: Bool = false
    var isFirstLaunch: Bool = false

    // Settings panels
    var activeSettingsTab: SettingsTab = .proxy

    // Computed status properties
    var statusIconName: String {
        switch connectionStatus {
        case .active:    return "shield.fill"
        case .partial:   return "shield.lefthalf.filled"
        case .error:     return "exclamationmark.triangle.fill"
        case .disabled:  return "shield.slash"
        case .connecting:return "arrow.triangle.2.circlepath"
        }
    }

    var statusColor: Color {
        switch connectionStatus {
        case .active:    return .green
        case .partial:   return .yellow
        case .error:     return .red
        case .disabled:  return .gray
        case .connecting:return .orange
        }
    }

    var statusText: String {
        switch connectionStatus {
        case .active:    return "Active"
        case .partial:   return "Partial"
        case .error:     return "Error"
        case .disabled:  return "Disabled"
        case .connecting:return "Connecting…"
        }
    }
}

// MARK: - Enums

enum ConnectionStatus: String, CaseIterable, Codable {
    case active, partial, error, disabled, connecting
}

enum PermissionStatus: String, CaseIterable {
    case pending, granted, denied
}

enum SettingsTab: String, CaseIterable, Identifiable {
    case proxy, tunnel, rotation, firewall

    var id: String { rawValue }

    var label: String {
        switch self {
        case .proxy:    return "Proxy"
        case .tunnel:   return "Tunnel"
        case .rotation: return "Rotation"
        case .firewall: return "Firewall"
        }
    }

    var icon: String {
        switch self {
        case .proxy:    return "network"
        case .tunnel:   return "lock.shield"
        case .rotation: return "arrow.triangle.2.circlepath"
        case .firewall: return "firewall"
        }
    }
}

// MARK: - Data Models

struct RuleSet: Identifiable {
    let id: String
    let name: String
    let description: String
    var isEnabled: Bool

    static var presets: [RuleSet] {
        [
            RuleSet(id: "anti-fingerprint", name: "Anti-Fingerprint",
                    description: "Browser & TLS fingerprint randomization", isEnabled: true),
            RuleSet(id: "ad-block", name: "Ad & Tracker Block",
                    description: "Block ads, analytics, and tracking scripts", isEnabled: true),
            RuleSet(id: "dns-privacy", name: "DNS Privacy",
                    description: "Encrypted DNS with query minimization", isEnabled: true),
            RuleSet(id: "web-rtc-leak", name: "WebRTC Leak Prevention",
                    description: "Prevent WebRTC IP address leaks", isEnabled: true),
            RuleSet(id: "geo-spoof", name: "Geo-Spoof Headers",
                    description: "Randomize geo-identifying HTTP headers", isEnabled: false),
            RuleSet(id: "ip-rotation", name: "Exit IP Rotation",
                    description: "Rotate exit IPs per time interval", isEnabled: true),
        ]
    }
}
