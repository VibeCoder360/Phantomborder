// SettingsWindow.swift
// Multi-tab settings window
// macOS 15.0+, Swift 6

import SwiftUI
import SwiftData

struct SettingsWindow: View {
    @Environment(AppState.self) private var appState
    @State private var selectedTab: SettingsTab = .proxy

    var body: some View {
        TabView(selection: $selectedTab) {
            ProxySettingsTab()
                .tabItem {
                    Label(SettingsTab.proxy.label, systemImage: SettingsTab.proxy.icon)
                }
                .tag(SettingsTab.proxy)

            TunnelSettingsTab()
                .tabItem {
                    Label(SettingsTab.tunnel.label, systemImage: SettingsTab.tunnel.icon)
                }
                .tag(SettingsTab.tunnel)

            RotationSettingsTab()
                .tabItem {
                    Label(SettingsTab.rotation.label, systemImage: SettingsTab.rotation.icon)
                }
                .tag(SettingsTab.rotation)

            FirewallSettingsTab()
                .tabItem {
                    Label(SettingsTab.firewall.label, systemImage: SettingsTab.firewall.icon)
                }
                .tag(SettingsTab.firewall)
        }
        .frame(width: 560, height: 480)
    }
}

// MARK: - Tab Views

// MARK: Proxy Settings

struct ProxySettingsTab: View {
    @Environment(\.modelContext) private var modelContext
    @Query private var settings: [ProxySettings]
    @State private var proxyMode: ProxyMode = .system
    @State private var customProxyAddress: String = ""
    @State private var customProxyPort: String = ""
    @State private var pacURL: String = ""
    @State private var bypassDomains: String = "localhost, 127.0.0.1, *.local"
    @State private var dnsProvider: DNSProvider = .encrypted
    @State private var customDNSServer: String = ""

    enum ProxyMode: String, CaseIterable {
        case system = "System Proxy"
        case transparent = "Transparent Proxy"
        case manual = "Manual Proxy"
        case pac = "PAC File"
    }

    enum DNSProvider: String, CaseIterable {
        case system = "System DNS"
        case encrypted = "Encrypted DNS (DoH)"
        case custom = "Custom Server"
    }

    var body: some View {
        Form {
            Section("Proxy Mode") {
                Picker("Mode", selection: $proxyMode) {
                    ForEach(ProxyMode.allCases, id: \.self) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)

                if proxyMode == .manual {
                    HStack {
                        TextField("Address", text: $customProxyAddress)
                            .textFieldStyle(.roundedBorder)
                        TextField("Port", text: $customProxyPort)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 80)
                    }
                }

                if proxyMode == .pac {
                    TextField("PAC URL", text: $pacURL)
                        .textFieldStyle(.roundedBorder)
                        .help("URL to Proxy Auto-Configuration file")
                }
            }

            Section("Bypass List") {
                TextField("Domains to bypass (comma separated)", text: $bypassDomains)
                    .textFieldStyle(.roundedBorder)
                    .help("Traffic matching these domains won't go through the proxy")
            }

            Section("DNS") {
                Picker("Provider", selection: $dnsProvider) {
                    ForEach(DNSProvider.allCases, id: \.self) { provider in
                        Text(provider.rawValue).tag(provider)
                    }
                }

                if dnsProvider == .custom {
                    TextField("DNS Server", text: $customDNSServer)
                        .textFieldStyle(.roundedBorder)
                        .help("e.g. 1.1.1.1 or https://dns.example.com/dns-query")
                }
            }

            Section("Advanced") {
                Toggle("Route only configured apps", isOn: .constant(true))
                    .help("Only apps in the app list will be routed through the tunnel")
                Toggle("Kill switch", isOn: .constant(false))
                    .help("Block all traffic if the tunnel disconnects unexpectedly")
                Toggle("IPv6 leak protection", isOn: .constant(true))
                    .help("Disable IPv6 to prevent IP leaks outside the tunnel")
            }
        }
        .formStyle(.grouped)
        .padding()
    }
}

// MARK: Tunnel Settings

struct TunnelSettingsTab: View {
    @State private var tunnelProtocol: TunnelProtocol = .wireGuard
    @State private var keepAliveInterval: Int = 25
    @State private var mtu: Int = 1420
    @State private var obfuscation: Bool = true
    @State private var splitTunneling: Bool = false
    @State private var customDNSSuffix: String = ""

    enum TunnelProtocol: String, CaseIterable {
        case wireGuard = "WireGuard"
        case noise = "Noise Protocol"
        case custom = "Custom"
    }

    var body: some View {
        Form {
            Section("Protocol") {
                Picker("Tunnel Protocol", selection: $tunnelProtocol) {
                    ForEach(TunnelProtocol.allCases, id: \.self) { proto in
                        Text(proto.rawValue).tag(proto)
                    }
                }
            }

            Section("Connection") {
                Stepper("Keep-alive interval: \(keepAliveInterval)s",
                        value: $keepAliveInterval, in: 5...120)
                Stepper("MTU: \(mtu) bytes",
                        value: $mtu, in: 576...9000)
            }

            Section("Obfuscation") {
                Toggle("Traffic obfuscation", isOn: $obfuscation)
                    .help("Wrap tunnel traffic to avoid DPI detection")
                if obfuscation {
                    Picker("Obfuscation method", selection: .constant(0)) {
                        Text("Shadowsocks-like").tag(0)
                        Text("TLS camouflage").tag(1)
                        Text("WStunnel").tag(2)
                    }
                }
            }

            Section("Split Tunneling") {
                Toggle("Enable split tunneling", isOn: $splitTunneling)
                    .help("Route only specific traffic through the tunnel")
                if splitTunneling {
                    TextField("Route DNS suffix", text: $customDNSSuffix)
                        .textFieldStyle(.roundedBorder)
                        .help("Only traffic matching this domain suffix goes through the tunnel")
                }
            }
        }
        .formStyle(.grouped)
        .padding()
    }
}

// MARK: Rotation Settings

struct TunnelSettingsTab_Previews: PreviewProvider {
    static var previews: some View {
        TunnelSettingsTab()
    }
}

// MARK: Rotation Settings

struct RotationSettingsTab: View {
    @State private var rotationEnabled: Bool = true
    @State private var rotationInterval: Int = 10
    @State private var rotationUnit: RotationUnit = .minutes
    @State private var rotationStrategy: RotationStrategy = .random
    @State private var maxReuseCount: Int = 1
    @State private var cooldownMinutes: Int = 30

    enum RotationUnit: String, CaseIterable {
        case minutes = "Minutes"
        case hours = "Hours"
        case sessions = "Sessions"
    }

    enum RotationStrategy: String, CaseIterable {
        case random = "Random"
        case sequential = "Sequential"
        case geographic = "Geographic Diversity"
        case latency = "Lowest Latency"
    }

    var body: some View {
        Form {
            Section("Schedule") {
                Toggle("Enable automatic rotation", isOn: $rotationEnabled)

                if rotationEnabled {
                    HStack {
                        Stepper("Every \(rotationInterval) \(rotationUnit.rawValue.lowercased())",
                                value: $rotationInterval, in: 1...1440)
                        Picker("", selection: $rotationUnit) {
                            ForEach(RotationUnit.allCases, id: \.self) { unit in
                                Text(unit.rawValue).tag(unit)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 100)
                    }
                }
            }

            Section("Strategy") {
                Picker("Selection method", selection: $rotationStrategy) {
                    ForEach(RotationStrategy.allCases, id: \.self) { strategy in
                        Text(strategy.rawValue).tag(strategy)
                    }
                }

                Stepper("Max reuse per identity: \(maxReuseCount)",
                        value: $maxReuseCount, in: 1...10)
                Stepper("Cooldown: \(cooldownMinutes) min",
                        value: $cooldownMinutes, in: 5...1440)
            }

            Section("Identity Pool") {
                LabeledContent("Available identities", value: "12")
                LabeledContent("Currently active", value: "1")

                Button("Import Identity…") {
                    // Open file import dialog
                }
                .buttonStyle(.bordered)

                Button("Generate New Identity") {
                    // Trigger identity generation
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .formStyle(.grouped)
        .padding()
    }
}

// MARK: Firewall Settings

struct FirewallSettingsTab: View {
    @Environment(\.modelContext) private var modelContext
    @Query private var rules: [FirewallRule]
    @State private var defaultAction: FirewallAction = .block
    @State private var showAddRule: Bool = false
    @State private var newRuleDomain: String = ""
    @State private var newRuleAction: FirewallAction = .block
    @State private var newRuleProtocol: String = "any"

    enum FirewallAction: String, CaseIterable {
        case allow = "Allow"
        case block = "Block"
        case redirect = "Redirect"
    }

    var body: some View {
        HSplitView {
            // Rule list sidebar
            VStack(spacing: 0) {
                Text("Rules")
                    .font(.headline)
                    .padding()

                Divider()

                List(selection: .constant(nil)) {
                    ForEach(rules) { rule in
                        FirewallRuleRow(rule: rule)
                    }
                }
                .listStyle(.sidebar)

                Divider()

                HStack {
                    Button {
                        showAddRule = true
                    } label: {
                        Label("Add Rule", systemImage: "plus")
                    }
                    .buttonStyle(.bordered)
                    .padding(8)

                    Spacer()

                    Picker("Default", selection: $defaultAction) {
                        ForEach(FirewallAction.allCases, id: \.self) { action in
                            Text(action.rawValue).tag(action)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 100)
                    .padding(8)
                }
            }
            .frame(minWidth: 200, idealWidth: 240)

            // Rule editor panel
            VStack(alignment: .leading, spacing: 16) {
                Text("Rule Editor")
                    .font(.headline)

                if showAddRule {
                    AddRuleView(
                        domain: $newRuleDomain,
                        action: $newRuleAction,
                        protocol: $newRuleProtocol,
                        onAdd: {
                            let rule = FirewallRule(
                                domain: newRuleDomain,
                                action: newRuleAction,
                                protocol: newRuleProtocol
                            )
                            modelContext.insert(rule)
                            newRuleDomain = ""
                            showAddRule = false
                        },
                        onCancel: {
                            showAddRule = false
                        }
                    )
                } else {
                    ContentUnavailableView {
                        Label("No Rule Selected", systemImage: "firewall")
                    } description: {
                        Text("Select a rule to edit, or add a new one.")
                    }
                }

                Spacer()
            }
            .padding()
            .frame(minWidth: 280)
        }
    }
}

struct FirewallRuleRow: View {
    let rule: FirewallRule

    var body: some View {
        HStack {
            Image(systemName: rule.actionIcon)
                .foregroundStyle(rule.actionColor)
                .frame(width: 16)

            VStack(alignment: .leading) {
                Text(rule.domain)
                    .font(.caption)
                Text(rule.protocol)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }
}

struct AddRuleView: View {
    @Binding var domain: String
    @Binding var action: FirewallSettingsTab.FirewallAction
    @Binding var `protocol`: String
    let onAdd: () -> Void
    let onCancel: () -> Void

    var body: some View {
        Form {
            Section("Condition") {
                TextField("Domain / IP / CIDR", text: $domain)
                    .textFieldStyle(.roundedBorder)
                TextField("Protocol", text: $`protocol`)
                    .textFieldStyle(.roundedBorder)
                    .help("e.g. tcp, udp, any, or port like :443")
            }

            Section("Action") {
                Picker("Action", selection: $action) {
                    ForEach(FirewallSettingsTab.FirewallAction.allCases, id: \.self) { a in
                        Text(a.rawValue).tag(a)
                    }
                }
            }

            HStack {
                Button("Cancel", role: .cancel, action: onCancel)
                    .buttonStyle(.bordered)
                Spacer()
                Button("Add Rule", action: onAdd)
                    .buttonStyle(.borderedProminent)
                    .disabled(domain.isEmpty)
            }
        }
        .formStyle(.grouped)
    }
}

// MARK: - SwiftData Models

@Model
final class ProxySettings {
    @Attribute(.unique) var id: UUID
    var proxyMode: String
    var proxyAddress: String
    var proxyPort: Int
    var pacURL: String
    var bypassDomains: [String]
    var dnsProvider: String
    var customDNSServer: String
    var killSwitch: Bool
    var ipv6LeakProtection: Bool
    var updatedAt: Date

    init(
        proxyMode: String = "system",
        proxyAddress: String = "",
        proxyPort: Int = 0,
        pacURL: String = "",
        bypassDomains: [String] = ["localhost", "127.0.0.1"],
        dnsProvider: String = "encrypted",
        customDNSServer: String = "",
        killSwitch: Bool = false,
        ipv6LeakProtection: Bool = true
    ) {
        self.id = UUID()
        self.proxyMode = proxyMode
        self.proxyAddress = proxyAddress
        self.proxyPort = proxyPort
        self.pacURL = pacURL
        self.bypassDomains = bypassDomains
        self.dnsProvider = dnsProvider
        self.customDNSServer = customDNSServer
        self.killSwitch = killSwitch
        self.ipv6LeakProtection = ipv6LeakProtection
        self.updatedAt = Date()
    }
}

@Model
final class FirewallRule {
    @Attribute(.unique) var id: UUID
    var domain: String
    var action: String
    var `protocol`: String
    var isEnabled: Bool
    var priority: Int
    var createdAt: Date

    init(domain: String, action: FirewallSettingsTab.FirewallAction, protocol: String) {
        self.id = UUID()
        self.domain = domain
        self.action = action.rawValue
        self.protocol = `protocol`
        self.isEnabled = true
        self.priority = 0
        self.createdAt = Date()
    }

    var actionIcon: String {
        switch action {
        case "Allow":    return "checkmark.circle.fill"
        case "Block":    return "xmark.circle.fill"
        case "Redirect": return "arrow.triangle.turn.up.right.circle.fill"
        default:         return "questionmark.circle.fill"
        }
    }

    var actionColor: Color {
        switch action {
        case "Allow":    return .green
        case "Block":    return .red
        case "Redirect": return .blue
        default:         return .gray
        }
    }
}

@Model
final class RotationSchedule {
    @Attribute(.unique) var id: UUID
    var isEnabled: Bool
    var intervalMinutes: Int
    var strategy: String
    var maxReuse: Int
    var cooldownMinutes: Int
    var updatedAt: Date

    init(
        isEnabled: Bool = true,
        intervalMinutes: Int = 10,
        strategy: String = "random",
        maxReuse: Int = 1,
        cooldownMinutes: Int = 30
    ) {
        self.id = UUID()
        self.isEnabled = isEnabled
        self.intervalMinutes = intervalMinutes
        self.strategy = strategy
        self.maxReuse = maxReuse
        self.cooldownMinutes = cooldownMinutes
        self.updatedAt = Date()
    }
}
