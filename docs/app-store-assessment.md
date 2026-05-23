# Mac App Store Distribution Assessment

## Executive Summary

**Feasibility: Possible with significant modifications.** Distributing Phantomborder through the Mac App Store requires architectural changes, entitlement adjustments, and compliance with App Store Review Guidelines. The app's core functionality (transparent proxy, traffic interception) is technically supported but sits in a sensitive permission category.

---

## App Store Compatibility Matrix

| Requirement | Status | Notes |
|---|---|---|
| Sandboxing | ⚠️ Challenge | Network Extension runs in its own sandbox, not the app sandbox. Main app can be sandboxed. |
| System Extension | ⚠️ Restricted | Network Extensions are supported on App Store but require special entitlement approval from Apple. |
| Hardened Runtime | ✅ Required | Already planned for notarization. Compatible with App Store requirements. |
| Code Signing | ✅ Required | Apple Distribution certificate needed. Already planned for notarization. |
| No Private APIs | ✅ Compliant | Using only public NetworkExtension and System Extension APIs. |
| macOS 15.0+ Target | ✅ Compliant | App Store allows minimum deployment target of macOS 15.0. |
| No JIT/Code Generation | ✅ Compliant | No dynamic code generation. |
| No Kernel Extensions | ✅ Compliant | Uses System Extensions (user-space), not KEXTs. |

---

## Key Challenges

### 1. Network Extension Entitlement Approval (HIGH IMPACT)

Apple requires **explicit approval** for apps using the `com.apple.developer.networking.networkextension` entitlement with `transparent-proxy-provider` or `content-filter-provider` capabilities.

**Process**:
1. Request the entitlement via [Apple's developer portal](https://developer.apple.com/contact/request/network-extension/).
2. Apple reviews the request — typically takes 1-4 weeks.
3. Approval is not guaranteed. Apple evaluates whether the use case is justified.
4. Phantomborder's use case (privacy firewall with anonymization) is defensible but falls into a sensitive category.

**Mitigation**: Prepare a detailed justification covering user consent, privacy benefits, and why the entitlement is necessary. Reference similar approved apps (ad blockers, VPNs).

### 2. App Store Review Guidelines (MEDIUM IMPACT)

**Guideline 2.5.2 — Software that alters or interferes with system functionality**:
- Phantomborder intercepts system network traffic. This falls under this guideline.
- Apple may require a clear user-facing explanation of what is intercepted and why.
- The transparent proxy should be opt-in with explicit user consent.

**Guideline 5.1.1 — Data Collection and Storage**:
- ✅ Phantomborder's zero-telemetry design is a strength here.
- Must clearly disclose in App Store listing that no data is collected.
- The privacy policy (provided) satisfies this requirement.

**Guideline 2.4.5(ii) — VPN/DNS Apps**:
- Apps that route network traffic through external servers are reviewed under VPN guidelines.
- Phantomborder's tunnel relay feature triggers this guideline.
- Must include a clear disclosure that the relay server is user-controlled.
- If no built-in relay service is provided, this is easier to justify.

### 3. Sandbox Compatibility (MEDIUM IMPACT)

- The **Network Extension** runs in its own extension sandbox — this is separate from app sandboxing and is fully supported.
- The **Main App (menu bar agent)** must be sandboxed for App Store distribution.
- Sandboxing impacts:
  - File access is limited to the app container and user-selected files.
  - Network access requires `com.apple.security.network.client` (already in entitlements).
  - The encrypted SQLite database must live inside the app container.
  - No access to arbitrary system files.

**Required changes**:
- Move all persistent storage to the app's sandbox container.
- Ensure GRDB/SQLCipher database path uses `FileManager.default.containerURL`.
- Remove any hardcoded paths to `~/Library/Application Support/`.

### 4. Menu Bar App Considerations (LOW IMPACT)

- macOS 13+ supports menu bar extras (MenuBarExtra) in sandboxed apps.
- Phantomborder's SwiftUI menu bar UI using `MenuBarExtra` is compatible.
- `LSUIElement = YES` is supported in sandboxed apps.

### 5. System Extension Installation Flow (LOW IMPACT)

- App Store apps can install system extensions via `OSSystemExtensionManager`.
- The user still sees the system approval prompt — this is not bypassed by App Store distribution.
- The extension must be bundled within the app's `Contents/Library/SystemExtensions/` directory.

---

## Required Changes for App Store Distribution

### Code Changes

1. **Enable App Sandbox**: Add `com.apple.security.app-sandbox` entitlement to the main app target.
2. **Container-based storage**: Use app container URLs instead of hardcoded paths.
3. **Entitlement approval workflow**: Submit request to Apple before submitting the app.
4. **Info.plist additions**:
   - `NSSystemExtensionUsageDescription` — explain why the extension is needed.
   - `NSNetworkExtensionUsageDescription` — if using VPN features.
5. **App Store metadata**: Prepare screenshots, description, keywords, and category (Utilities or Security).

### Process Steps

1. Apply for Network Extension entitlement via Apple developer portal.
2. Wait for approval (1-4 weeks).
3. Configure App Sandbox in Xcode project.
4. Test thoroughly in sandboxed configuration.
5. Submit for App Store review.

### Estimated Timeline

| Step | Duration |
|---|---|
| Entitlement request | 1-4 weeks (Apple review) |
| Sandbox migration + testing | 1-2 weeks |
| App Store submission preparation | 1 week |
| App Store review | 1-7 days |
| **Total** | **3-7 weeks** |

---

## Recommendation

**Dual distribution** is the recommended strategy:

1. **GitHub Releases (primary)**: Ship signed + notarized `.dmg` files immediately. No entitlement approval needed, no sandbox restrictions, full feature set available. Serves power users and privacy-conscious users who prefer direct downloads.

2. **Mac App Store (secondary)**: Apply for Network Extension entitlement. Once approved, submit a sandboxed version. This provides discoverability and easier updates for mainstream users. May require minor feature limitations due to sandbox constraints.

The GitHub release workflow (provided in `.github/workflows/release.yml`) handles the primary distribution channel. App Store distribution can be pursued in parallel as a future milestone.
