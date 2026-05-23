# Phantomborder

Anonymizing firewall for macOS. Intercept, filter, and anonymize your network traffic.

## Overview

Phantomborder is a menu-bar application that combines firewall capabilities with privacy-preserving tunnel routing. It uses macOS's NetworkExtension framework to intercept traffic at the system level, applies user-defined firewall rules, and can route selected traffic through encrypted relay tunnels with automatic identity rotation.

## Modules

- ``CoreProxy`` — Transparent proxy provider that intercepts network traffic via NETransparentProxyProvider.
- ``TunnelEngine`` — Manages relay tunnel connections using pluggable protocols (Noise, WireGuard).
- ``FirewallEngine`` — Parses and evaluates firewall rules against network connections.
- ``IdentityRotator`` — Rotates network identities (MAC addresses, encryption keys, fingerprints) on schedule.
- ``UI`` — SwiftUI menu-bar interface for configuration and status monitoring.

## Getting Started

### System Requirements

- macOS 15.0 (Sequoia) or later
- Apple Silicon or Intel Mac

### Installation

Download the latest release from [GitHub](https://github.com/VibeCoder360/Phantomborder/releases) or build from source:

```bash
git clone https://github.com/VibeCoder360/Phantomborder.git
cd Phantomborder
swift build -c release
```

### Quick Start

1. Launch Phantomborder.
2. Grant system extension permission when prompted.
3. Enable the proxy from the menu bar icon.
4. Configure firewall rules in the Rules panel.
5. Optionally set up a relay tunnel for anonymized routing.
