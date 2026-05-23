// RuleEditorViews.swift — Phantomborder FirewallEngine
// SwiftUI views for user-custom rule editing.

import Foundation
#if canImport(SwiftUI)
import SwiftUI

// MARK: - Rule List View

/// Main view for browsing and managing firewall rules and rule sets.
@available(macOS 15.0, *)
public struct FirewallRulesView: View {
    @State private var selectedTab: RuleTab = .ruleSets
    @State private var ruleSets: [RuleSet] = []
    @State private var standaloneRules: [FirewallRule] = []
    @State private var searchText: String = ""
    @State private var showingAddRule = false
    @State private var showingImport = false

    public enum RuleTab: String, CaseIterable {
        case ruleSets = "Rule Sets"
        case customRules = "Custom Rules"
        case presets = "Built-in"
    }

    public init() {}

    public var body: some View {
        TabView(selection: $selectedTab) {
            ruleSetsTab.tag(RuleTab.ruleSets)
            customRulesTab.tag(RuleTab.customRules)
            presetsTab.tag(RuleTab.presets)
        }
        .frame(minWidth: 700, idealWidth: 800, minHeight: 500)
        .searchable(text: $searchText, prompt: "Search rules...")
        .toolbar {
            ToolbarItemGroup {
                Button {
                    showingAddRule = true
                } label: {
                    Label("Add Rule", systemImage: "plus")
                }

                Button {
                    showingImport = true
                } label: {
                    Label("Import Filter List", systemImage: "doc.badge.arrow.down")
                }
            }
        }
        .sheet(isPresented: $showingAddRule) {
            AddRuleView()
        }
        .sheet(isPresented: $showingImport) {
            ImportFilterListView()
        }
    }

    // MARK: - Rule Sets Tab

    @ViewBuilder
    private var ruleSetsTab: some View {
        List(ruleSets.filter { searchText.isEmpty || $0.name.localizedCaseInsensitiveContains(searchText) }) { ruleSet in
            RuleSetRow(ruleSet: ruleSet)
                .tag(ruleSet.id)
        }
        .overlay {
            if ruleSets.isEmpty {
                ContentUnavailableView(
                    "No Rule Sets",
                    systemImage: "shield.lefthalf.filled",
                    description: Text("Add or import a rule set to get started")
                )
            }
        }
    }

    // MARK: - Custom Rules Tab

    @ViewBuilder
    private var customRulesTab: some View {
        List(standaloneRules.filter { searchText.isEmpty || $0.name.localizedCaseInsensitiveContains(searchText) }) { rule in
            RuleRow(rule: rule)
        }
        .overlay {
            if standaloneRules.isEmpty {
                ContentUnavailableView(
                    "No Custom Rules",
                    systemImage: "pencil.line",
                    description: Text("Create a custom rule to block or allow specific traffic")
                )
            }
        }
    }

    // MARK: - Presets Tab

    @ViewBuilder
    private var presetsTab: some View {
        List(RulePresets.allPresets.filter { searchText.isEmpty || $0.name.localizedCaseInsensitiveContains(searchText) }) { preset in
            RuleSetRow(ruleSet: preset)
        }
    }
}

// MARK: - Rule Set Row

@available(macOS 15.0, *)
struct RuleSetRow: View {
    let ruleSet: RuleSet
    @State private var isEnabled: Bool

    init(ruleSet: RuleSet) {
        self.ruleSet = ruleSet
        self._isEnabled = State(initialValue: ruleSet.isEnabled)
    }

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Text(ruleSet.name)
                    .font(.headline)
                Text(ruleSet.description)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)

                HStack(spacing: 12) {
                    Label("\(ruleSet.ruleCount) rules", systemImage: "list.bullet")
                    Label(ruleSet.category.rawValue.capitalized, systemImage: "tag")
                    if ruleSet.isBuiltIn {
                        Label("Built-in", systemImage: "lock.fill")
                    }
                }
                .font(.caption2)
                .foregroundStyle(.tertiary)
            }

            Spacer()

            Toggle("", isOn: $isEnabled)
                .toggleStyle(.switch)
                .labelsHidden()
        }
        .padding(.vertical, 4)
    }
}

// MARK: - Rule Row

@available(macOS 15.0, *)
struct RuleRow: View {
    let rule: FirewallRule

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Text(rule.name)
                    .font(.subheadline)
                HStack(spacing: 8) {
                    Image(systemName: rule.action.effectiveAction == .block ? "hand.raised.fill" : "checkmark.circle.fill")
                        .foregroundStyle(rule.action.effectiveAction == .block ? .red : .green)
                        .font(.caption)
                    Text(rule.type.displayName)
                        .font(.caption)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.quaternary, in: Capsule())
                    Text(rule.priority.displayName)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            if !rule.isEnabled {
                Text("Disabled")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.vertical, 2)
    }
}

// MARK: - Add Rule View

@available(macOS 15.0, *)
struct AddRuleView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var ruleName = ""
    @State private var ruleType: RuleTypeSelection = .domain
    @State private var ruleAction: RuleAction = .blockWithLogging
    @State private var rulePriority: RulePriority = .medium
    @State private var domainPattern = ""
    @State private var domainMatchType: DomainMatchType = .domainAndSubdomains
    @State private var ipCIDR = ""
    @State private var protocolType: ProtocolType = .both
    @State private var portSpec: PortSpecSelection = .all
    @State private var blockWebRTC = false
    @State private var appBundleId = ""

    enum RuleTypeSelection: String, CaseIterable {
        case domain = "Domain"
        case ipRange = "IP Range"
        case protocolRule = "Protocol/Port"
        case app = "Application"
    }

    enum PortSpecSelection: String, CaseIterable {
        case all = "All Ports"
        case specific = "Specific Port"
        case range = "Port Range"
        case common = "Common (80, 443)"
    }

    public init() {}

    public var body: some View {
        VStack(spacing: 16) {
            Text("Add Firewall Rule")
                .font(.title2.bold())

            Form {
                Section("General") {
                    TextField("Rule Name", text: $ruleName)
                    Picker("Type", selection: $ruleType) {
                        ForEach(RuleTypeSelection.allCases, id: \.self) { type in
                            Text(type.rawValue).tag(type)
                        }
                    }
                    Picker("Action", selection: $ruleAction) {
                        ForEach(RuleAction.allCases, id: \.self) { action in
                            Text(action.rawValue.replacingOccurrences(of: "_", with: " ").capitalized)
                                .tag(action)
                        }
                    }
                    Picker("Priority", selection: $rulePriority) {
                        Text("Critical").tag(RulePriority.critical)
                        Text("High").tag(RulePriority.high)
                        Text("Medium").tag(RulePriority.medium)
                        Text("Low").tag(RulePriority.low)
                    }
                }

                typeSpecificSection
            }
            .formStyle(.grouped)

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Add Rule") {
                    // TODO: Add rule via engine
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .disabled(ruleName.isEmpty)
            }
        }
        .padding()
        .frame(width: 500, height: 500)
    }

    @ViewBuilder
    private var typeSpecificSection: some View {
        switch ruleType {
        case .domain:
            Section("Domain Rule") {
                TextField("Domain Pattern", text: $domainPattern, prompt: Text("*.example.com"))
                Picker("Match Type", selection: $domainMatchType) {
                    ForEach(DomainMatchType.allCases, id: \.self) { mt in
                        Text(mt.rawValue).tag(mt)
                    }
                }
            }
        case .ipRange:
            Section("IP Range Rule") {
                TextField("CIDR Range", text: $ipCIDR, prompt: Text("192.168.1.0/24"))
            }
        case .protocolRule:
            Section("Protocol Rule") {
                Picker("Protocol", selection: $protocolType) {
                    ForEach(ProtocolType.allCases, id: \.self) { pt in
                        Text(pt.rawValue.uppercased()).tag(pt)
                    }
                }
                Picker("Ports", selection: $portSpec) {
                    ForEach(PortSpecSelection.allCases, id: \.self) { ps in
                        Text(ps.rawValue).tag(ps)
                    }
                }
                Toggle("Block WebRTC (STUN/TURN)", isOn: $blockWebRTC)
            }
        case .app:
            Section("Application Rule") {
                TextField("Bundle Identifier", text: $appBundleId, prompt: Text("com.example.app"))
            }
        }
    }
}

// MARK: - Import Filter List View

@available(macOS 15.0, *)
struct ImportFilterListView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var filterListURL = ""
    @State private var name = ""
    @State private var category: RuleCategory = .ad

    public init() {}

    public var body: some View {
        VStack(spacing: 16) {
            Text("Import Filter List")
                .font(.title2.bold())

            Form {
                Section("Source") {
                    TextField("Filter List URL", text: $filterListURL, prompt: Text("https://easylist.to/easylist/easylist.txt"))
                    TextField("Name", text: $name, prompt: Text("EasyList"))
                    Picker("Category", selection: $category) {
                        ForEach(RuleCategory.allCases, id: \.self) { cat in
                            Text(cat.rawValue.capitalized).tag(cat)
                        }
                    }
                }
            }
            .formStyle(.grouped)

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Import") {
                    // TODO: Fetch and import
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .disabled(filterListURL.isEmpty)
            }
        }
        .padding()
        .frame(width: 450, height: 300)
    }
}

// MARK: - Priority Display

extension RulePriority {
    var displayName: String {
        switch self {
        case .critical: return "Critical"
        case .high: return "High"
        case .medium: return "Medium"
        case .low: return "Low"
        case .custom(let v): return "Custom (\(v))"
        }
    }
}

#endif
