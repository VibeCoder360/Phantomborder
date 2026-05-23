// OnboardingView.swift
// First-launch onboarding wizard
// macOS 15.0+, Swift 6

import SwiftUI

struct OnboardingView: View {
    @Environment(AppState.self) private var appState
    @State private var currentStep: OnboardingStep = .welcome
    @State private var enableDefaultRules: Bool = true
    @State private var enableKillSwitch: Bool = false
    @State private var selectedProxyMode: ProxyModeChoice = .transparent
    @State private var rotationEnabled: Bool = true

    enum OnboardingStep: Int, CaseIterable {
        case welcome = 0
        case permission
        case configure
        case ready

        var title: String {
            switch self {
            case .welcome:   return "Welcome to Phantomborder"
            case .permission: return "System Permission"
            case .configure: return "Quick Setup"
            case .ready:     return "You're All Set"
            }
        }

        var subtitle: String {
            switch self {
            case .welcome:   return "Network privacy & identity protection for macOS"
            case .permission: return "Phantomborder needs Network Extension permission to intercept traffic"
            case .configure: return "Choose your preferred default settings"
            case .ready:     return "Your shield is ready to activate"
            }
        }
    }

    enum ProxyModeChoice: String, CaseIterable {
        case transparent = "Transparent"
        case system = "System Proxy"
        case manual = "Manual"

        var description: String {
            switch self {
            case .transparent: return "Intercept all traffic automatically (recommended)"
            case .system:      return "Use macOS system proxy settings"
            case .manual:     return "Configure proxy address manually"
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            // Step content
            Group {
                switch currentStep {
                case .welcome:
                    welcomeContent
                case .permission:
                    permissionContent
                case .configure:
                    configureContent
                case .ready:
                    readyContent
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .padding(.horizontal, 40)

            // Bottom navigation
            Divider()
            HStack {
                if currentStep != .welcome {
                    Button("Back") {
                        withAnimation(.easeInOut(duration: 0.25)) {
                            currentStep = OnboardingStep(rawValue: currentStep.rawValue - 1)!
                        }
                    }
                    .buttonStyle(.bordered)
                }

                Spacer()

                // Progress dots
                HStack(spacing: 6) {
                    ForEach(OnboardingStep.allCases, id: \.rawValue) { step in
                        Circle()
                            .fill(step == currentStep ? Color.accentColor : Color.gray.opacity(0.3))
                            .frame(width: 8, height: 8)
                    }
                }

                Spacer()

                if currentStep == .ready {
                    Button("Launch Phantomborder") {
                        withAnimation(.easeInOut(duration: 0.25)) {
                            appState.showOnboarding = false
                            appState.isEnabled = true
                            appState.connectionStatus = .connecting
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                } else {
                    Button("Continue") {
                        withAnimation(.easeInOut(duration: 0.25)) {
                            if currentStep == .permission {
                                openNetworkExtensionSettings()
                            }
                            currentStep = OnboardingStep(rawValue: currentStep.rawValue + 1)!
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                }
            }
            .padding()
        }
        .frame(width: 520, height: 400)
    }

    // MARK: - Step Contents

    var welcomeContent: some View {
        VStack(spacing: 24) {
            Spacer()

            Image(systemName: "shield.checkered")
                .font(.system(size: 64))
                .foregroundStyle(
                    .linearGradient(
                        colors: [.cyan, .blue, .purple],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )

            VStack(spacing: 8) {
                Text(currentStep.title)
                    .font(.largeTitle)
                    .bold()
                Text(currentStep.subtitle)
                    .font(.title3)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }

            VStack(alignment: .leading, spacing: 12) {
                FeatureRow(icon: "network", title: "Transparent Proxy",
                           desc: "Intercept traffic without configuration")
                FeatureRow(icon: "person.crop.circle.badge.shield", title: "Identity Rotation",
                           desc: "Rotate exit identities automatically")
                FeatureRow(icon: "firewall", title: "Rule-based Firewall",
                           desc: "Block or redirect traffic by domain/IP")
                FeatureRow(icon: "lock.shield", title: "Traffic Obfuscation",
                           desc: "Avoid deep packet inspection")
            }
            .padding(.top, 8)

            Spacer()
        }
    }

    var permissionContent: some View {
        VStack(spacing: 24) {
            Spacer()

            Image(systemName: "exclamationmark.shield")
                .font(.system(size: 56))
                .foregroundStyle(.orange)

            VStack(spacing: 8) {
                Text(currentStep.title)
                    .font(.title)
                    .bold()
                Text(currentStep.subtitle)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("What happens next:")
                    .font(.headline)
                Text("1. System Settings will open automatically")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Text("2. Find \"Phantomborder\" in the Network Extensions list")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Text("3. Toggle it ON and authenticate with Touch ID or password")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Text("4. Return here to continue setup")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: 340, alignment: .leading)
            .padding(.top, 8)

            Spacer()
        }
    }

    var configureContent: some View {
        VStack(spacing: 20) {
            Spacer()

            VStack(spacing: 8) {
                Text(currentStep.title)
                    .font(.title)
                    .bold()
                Text(currentStep.subtitle)
                    .font(.body)
                    .foregroundStyle(.secondary)
            }

            VStack(alignment: .leading, spacing: 16) {
                // Proxy mode
                VStack(alignment: .leading, spacing: 6) {
                    Text("Proxy Mode")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                        .textCase(.uppercase)
                    Picker("Proxy Mode", selection: $selectedProxyMode) {
                        ForEach(ProxyModeChoice.allCases, id: \.self) { mode in
                            Text(mode.rawValue).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    Text(selectedProxyMode.description)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Divider()

                // Rule sets
                Toggle("Enable default rule sets", isOn: $enableDefaultRules)
                    .help("Anti-fingerprint, ad-block, DNS privacy, WebRTC leak prevention")

                Divider()

                // Identity rotation
                Toggle("Enable automatic identity rotation", isOn: $rotationEnabled)
                    .help("Rotate exit identity every 10 minutes")

                Divider()

                // Kill switch
                Toggle("Enable kill switch", isOn: $enableKillSwitch)
                    .help("Block traffic if tunnel disconnects")
            }
            .padding(16)
            .background(.ultraThinMaterial, in: .rect(cornerRadius: 12))

            Spacer()
        }
    }

    var readyContent: some View {
        VStack(spacing: 24) {
            Spacer()

            Image(systemName: "checkmark.seal.fill")
                .font(.system(size: 64))
                .foregroundStyle(.green)

            VStack(spacing: 8) {
                Text(currentStep.title)
                    .font(.largeTitle)
                    .bold()
                Text("Your privacy shield is configured and ready.")
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }

            HStack(spacing: 24) {
                MiniStatView(icon: "shield.fill", color: .green,
                             title: "Proxy", value: selectedProxyMode.rawValue)
                MiniStatView(icon: "arrow.triangle.2.circlepath", color: .blue,
                             title: "Rotation", value: rotationEnabled ? "On" : "Off")
                MiniStatView(icon: "hand.raised.fill", color: .orange,
                             title: "Rules", value: enableDefaultRules ? "Active" : "Off")
                MiniStatView(icon: "xmark.shield", color: .red,
                             title: "Kill Switch", value: enableKillSwitch ? "On" : "Off")
            }
            .padding(.top, 8)

            Text("Click \"Launch\" to activate your protection.")
                .font(.callout)
                .foregroundStyle(.secondary)

            Spacer()
        }
    }
}

// MARK: - Supporting Views

struct FeatureRow: View {
    let icon: String
    let title: String
    let desc: String

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.title2)
                .foregroundStyle(.secondary)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.callout)
                    .fontWeight(.medium)
                Text(desc)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

struct MiniStatView: View {
    let icon: String
    let color: Color
    let title: String
    let value: String

    var body: some View {
        VStack(spacing: 6) {
            Image(systemName: icon)
                .font(.title2)
                .foregroundStyle(color)
            Text(value)
                .font(.headline)
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .frame(width: 80)
        .padding(.vertical, 8)
        .background(.ultraThinMaterial, in: .rect(cornerRadius: 8))
    }
}

// MARK: - Deep Link Helper (duplicate-safe)

private func openNetworkExtensionSettings() {
    let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_NetworkExtensions")!
    NSWorkspace.shared.open(url)
}
