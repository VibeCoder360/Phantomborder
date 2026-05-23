# Phantomborder — Developer Documentation

## Architecture Overview

Phantomborder uses a **two-process architecture** with XPC inter-process communication:

```
┌─────────────────────────────────────────────────┐
│                   macOS OS Services              │
│  NetworkExtension Framework │ System Settings UI │
│  Secure Enclave             │ Keychain           │
└──────────┬──────────────────┴──────────┬─────────┘
           │  syscall                    │  preferences
           ▼                             ▼
┌──────────────────────┐    XPC    ┌──────────────────────┐
│   System Extension   │◄────────►│     Main App          │
│  (NetworkExtension)  │           │   (Menu Bar Agent)    │
│                      │           │                      │
│  ┌────────────────┐  │           │  ┌────────────────┐  │
│  │ CoreProxy      │  │           │  │ UI (SwiftUI)    │  │
│  │ Transparent    │  │           │  │ Menu bar views  │  │
│  │ Proxy Provider │  │           │  │ Settings panels │  │
│  └───────┬────────┘  │           │  └────────────────┘  │
│          │           │           │  ┌────────────────┐  │
│  ┌───────▼────────┐  │           │  │ FirewallEngine  │  │
│  │ FirewallEngine │  │           │  │ Rule evaluation │  │
│  │ Rule matching  │  │           │  │ CRUD           │  │
│  └───────┬────────┘  │           │  └────────────────┘  │
│          │           │           │  ┌────────────────┐  │
│  ┌───────▼────────┐  │           │  │ IdentityRotator│  │
│  │ TunnelEngine   │  │           │  │ Key rotation   │  │
│  │ Relay tunnel   │  │           │  │ MAC spoofing   │  │
│  │ Noise/WireGuard│  │           │  └────────────────┘  │
│  └────────────────┘  │           │                      │
│  ┌────────────────┐  │           │  ┌────────────────┐  │
│  │ IdentityRotator│  │           │  │ Data Store     │  │
│  │ (extension-    │  │           │  │ (SQLite/GRDB)  │  │
│  │  side impl)    │  │           │  └────────────────┘  │
│  └────────────────┘  │           │                      │
└──────────────────────┘           └──────────────────────┘
```

### Modules

| Module | Location | Purpose |
|---|---|---|
| **CoreProxy** | System Extension | NETransparentProxyProvider implementation, packet interception, XPC client |
| **TunnelEngine** | Shared | Relay tunnel management, protocol handlers (Noise, WireGuard), connection lifecycle |
| **FirewallEngine** | Shared | Rule parsing, matching (domain, IP, port, regex), allow/block list modes |
| **IdentityRotator** | Shared | Secure Enclave key generation, MAC randomization, fingerprint rotation scheduling |
| **UI** | Main App | SwiftUI menu bar interface, settings views, status popovers, rule editor |

### Data Flow

1. **Interception**: macOS routes matching traffic to the system extension via NetworkExtension framework.
2. **Rule Evaluation**: CoreProxy passes connection metadata to FirewallEngine. Rules are evaluated in priority order.
3. **Tunneling**: If a rule specifies tunneling, the connection is handed to TunnelEngine, which establishes/reuses a relay tunnel.
4. **Identity Rotation**: IdentityRotator provides rotated credentials (keys, MAC, fingerprint) to TunnelEngine before each tunnel establishment.
5. **Persistence**: All configuration and state are stored in an encrypted SQLite database via GRDB, accessible to both processes.

### XPC Interface

The main app and system extension communicate via XPC:

```
protocol PhantomborderXPCProtocol {
    // App → Extension
    func setRules(_ rules: [FirewallRule]) async throws
    func setTunnelConfig(_ config: TunnelConfig) async throws
    func setIdentitySchedule(_ schedule: RotationSchedule) async throws
    func enableProxy() async throws
    func disableProxy() async throws
    
    // Extension → App
    func reportTrafficStats(_ stats: TrafficStats) async
    func reportConnectionEvent(_ event: ConnectionEvent) async
}
```

### Tech Stack

- **Language**: Swift 6.0 (strict concurrency)
- **UI Framework**: SwiftUI (Tab-based navigation)
- **System Integration**: NetworkExtension, System Extension framework
- **Networking**: Network.framework, Noise Protocol, WireGuard
- **Cryptography**: CryptoKit, Secure Enclave
- **Data Store**: SQLite via GRDB.swift
- **IPC**: XPC (NSXPCConnection)
- **Testing**: XCTest

## How to Add Rule Sets

A **rule set** is a collection of firewall rules that can be activated together. Phantomborder supports:

- **Built-in rule sets**: Shipped with the app, loaded from bundled JSON files.
- **Custom rule sets**: User-created via the UI or imported from URL/file.

### Rule Format

Each rule is defined as:

```json
{
  "id": "block-facebook-trackers",
  "name": "Block Facebook Trackers",
  "description": "Blocks known Facebook tracking domains",
  "action": "block",
  "match": {
    "type": "domain_wildcard",
    "pattern": "*.facebook.com",
    "protocols": ["tcp"],
    "ports": [443, 80]
  },
  "tunnel_if_blocked": false,
  "priority": 100
}
```

### Match Types

| Type | Pattern Example | Description |
|---|---|---|
| `domain_exact` | `tracker.example.com` | Matches a single domain exactly |
| `domain_wildcard` | `*.example.com` | Matches subdomains (not the bare domain itself) |
| `domain_suffix` | `.example.com` | Matches the domain and all subdomains |
| `ip_cidr` | `192.168.1.0/24` | Matches IP addresses in a CIDR range |
| `ip_exact` | `10.0.0.1` | Matches a single IP address |
| `regex` | `tracker-[0-9]+\\.example\\.com` | Regex pattern against the domain |

### Creating a Built-in Rule Set

1. Create a JSON file at `Sources/FirewallEngine/Resources/Rules/<set-name>.json`:

```json
{
  "metadata": {
    "name": "My Rule Set",
    "description": "Description of what this set blocks/allows",
    "version": "1.0",
    "author": "Your Name"
  },
  "rules": [
    {
      "id": "rule-1",
      "name": "Block Ad Server",
      "action": "block",
      "match": {
        "type": "domain_suffix",
        "pattern": ".ads.example.com",
        "protocols": ["tcp"],
        "ports": [443, 80]
      },
      "priority": 50
    }
  ]
}
```

2. Register it in `FirewallEngine`'s rule set registry:

```swift
// Sources/FirewallEngine/BuiltInRuleSets.swift

extension FirewallEngine {
    static let builtInRuleSets: [URL] = [
        Bundle.module.url(forResource: "block-ads", withExtension: "json")!,
        Bundle.module.url(forResource: "block-trackers", withExtension: "json")!,
        Bundle.module.url(forResource: "my-rule-set", withExtension: "json")!,
    ]
}
```

3. Add the JSON file to your SPM target's resources:

```swift
// Package.swift
.target(
    name: "FirewallEngine",
    resources: [.process("Resources/Rules")]
)
```

### Rule Evaluation Order

Rules are evaluated in **priority order** (higher number = evaluated first). When two rules match the same connection:
- The higher-priority rule wins.
- On tie, the first-defined rule wins.

Actions: `block` (drop the connection), `allow` (pass through), `tunnel` (route through relay), `tunnel_block` (try tunnel; if unavailable, block).

## How to Add Relay Protocols

Phantomborder's `TunnelEngine` supports pluggable relay protocols. Each protocol is implemented as a type conforming to `RelayProtocol`.

### Protocol Interface

```swift
// Sources/TunnelEngine/RelayProtocol.swift

/// A relay protocol that can establish and manage encrypted tunnels.
protocol RelayProtocol: Sendable {
    /// Human-readable protocol name (e.g., "Noise", "WireGuard")
    static var name: String { get }
    
    /// Initialize with server configuration
    init(config: RelayConfig) throws
    
    /// Establish a tunnel connection
    func connect() async throws -> TunnelConnection
    
    /// Close the tunnel
    func disconnect() async
    
    /// Returns true if the tunnel is currently connected
    var isConnected: Bool { get async }
    
    /// Send data through the tunnel
    func send(_ data: Data) async throws
    
    /// Receive data from the tunnel
    func receive() async throws -> Data
}
```

### Implementing a New Protocol

Create a new file in `Sources/TunnelEngine/Protocols/`:

```swift
// Sources/TunnelEngine/Protocols/MyProtocol.swift

import Foundation
import CryptoKit

struct MyProtocol: RelayProtocol {
    static let name = "MyProtocol"
    
    private let config: RelayConfig
    private var state: ConnectionState?
    
    init(config: RelayConfig) throws {
        self.config = config
        // Validate config fields specific to this protocol
        guard config.parameters["my_key"] != nil else {
            throw TunnelError.invalidConfiguration("my_key required")
        }
    }
    
    func connect() async throws -> TunnelConnection {
        // 1. Perform handshake
        // 2. Establish encrypted channel
        // 3. Return TunnelConnection with send/receive closures
        
        return TunnelConnection(
            protocolName: Self.name,
            remoteEndpoint: config.serverEndpoint,
            localInterface: nil,
            mtu: 1280,
            send: { [weak self] data in
                try await self?.send(data)
            },
            receive: { [weak self] in
                try await self?.receive() ?? Data()
            },
            disconnect: { [weak self] in
                await self?.disconnect()
            }
        )
    }
    
    func disconnect() async {
        state = nil
    }
    
    var isConnected: Bool {
        get async { state != nil }
    }
    
    func send(_ data: Data) async throws {
        guard let state else { throw TunnelError.notConnected }
        // Encrypt and send data to relay
    }
    
    func receive() async throws -> Data {
        guard let state else { throw TunnelError.notConnected }
        // Receive and decrypt data from relay
        return Data()
    }
    
    private enum ConnectionState {
        case handshake
        case established(key: SymmetricKey, nonce: UInt64)
    }
}
```

### Registering the Protocol

Add the protocol to `TunnelEngine`'s protocol registry:

```swift
// Sources/TunnelEngine/TunnelEngine+Protocols.swift

extension TunnelEngine {
    static let availableProtocols: [RelayProtocol.Type] = [
        NoiseProtocol.self,
        WireGuardProtocol.self,
        MyProtocol.self,  // ← Add here
    ]
}
```

### Relay Configuration

Users configure the protocol via the UI, which produces a `RelayConfig`:

```swift
struct RelayConfig: Codable, Sendable {
    let serverEndpoint: String  // "relay.example.com:51820"
    let protocolType: String    // "MyProtocol"
    let parameters: [String: String]  // Protocol-specific key-value pairs
}
```

Add any protocol-specific UI fields in the tunnel settings view (`Sources/UI/Views/TunnelSettingsView.swift`).

### Testing Your Protocol

Add tests to `Tests/TunnelEngineTests/Protocols/MyProtocolTests.swift`:

```swift
import XCTest
@testable import TunnelEngine

final class MyProtocolTests: XCTestCase {
    func testConnectAndSend() async throws {
        let config = RelayConfig(
            serverEndpoint: "127.0.0.1:51820",
            protocolType: "MyProtocol",
            parameters: ["my_key": "test-value"]
        )
        let proto = try MyProtocol(config: config)
        
        // Test with a local mock server
        // let connection = try await proto.connect()
        // try await connection.send(Data("hello".utf8))
        // let received = try await connection.receive()
    }
    
    func testInvalidConfig() {
        let config = RelayConfig(
            serverEndpoint: "127.0.0.1:51820",
            protocolType: "MyProtocol",
            parameters: [:]  // Missing my_key
        )
        XCTAssertThrowsError(try MyProtocol(config: config))
    }
}
```

## Build & Development Workflow

### Prerequisites

- Xcode 16+ (for NetworkExtension framework)
- Swift 6.0 toolchain
- macOS 15.0 SDK

### Building

```bash
# Build all targets
swift build

# Build release
swift build -c release

# Build with Xcode (for code signing + extension testing)
xcodebuild -scheme PhantomborderAgent -configuration Debug
```

### Running

```bash
# Run the menu bar agent
swift run PhantomborderAgent

# Run tests
swift test
```

### Project Structure

```
Phantomborder/
├── Package.swift
├── Sources/
│   ├── CoreProxy/          # System extension (NETransparentProxyProvider)
│   ├── TunnelEngine/       # Relay tunnel protocols and management
│   ├── FirewallEngine/     # Rule parsing, matching, persistence
│   ├── IdentityRotator/    # Key rotation, MAC spoofing
│   └── UI/                 # SwiftUI menu bar app
├── Tests/
│   ├── CoreProxyTests/
│   ├── TunnelEngineTests/
│   ├── FirewallEngineTests/
│   └── IdentityRotatorTests/
├── Resources/
│   └── Rules/              # Built-in rule set JSON files
├── .entitlements/
│   ├── PhantomborderAgent.entitlements
│   └── PhantomborderExtension.entitlements
├── .github/workflows/
│   ├── build.yml
│   └── release.yml
└── docs/
```
