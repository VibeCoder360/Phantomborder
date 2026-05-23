# Phantomborder — Setup Guide

Phantomborder is an anonymizing firewall for macOS. It intercepts network traffic at the system level via a transparent proxy, applies user-defined firewall rules, and routes selected traffic through encrypted relay tunnels with rotating identities.

## System Requirements

| Requirement | Minimum |
|---|---|
| macOS | 15.0 (Sequoia) or later |
| Architecture | Apple Silicon (ARM64) or Intel (x86_64) |
| Disk Space | ~25 MB |
| Privileges | Administrator (for system extension installation) |

## Installation

### From Disk Image (.dmg)

1. Download the latest `Phantomborder.dmg` from [GitHub Releases](https://github.com/VibeCoder360/Phantomborder/releases).
2. Double-click the `.dmg` to mount it.
3. Drag **Phantomborder.app** to your **Applications** folder.
4. Launch Phantomborder from Applications (or Spotlight).

### From Source

```bash
git clone https://github.com/VibeCoder360/Phantomborder.git
cd Phantomborder
swift build -c release
```

Open the resulting `.build/release/PhantomborderAgent.app`.

## First Launch & System Extension Approval

When Phantomborder launches for the first time:

1. **System Extension prompt** — macOS asks for permission to install the network extension. Click **Allow**.
2. **Network Extension approval** — Go to **System Settings → Privacy & Security → Network Extensions** and enable the Phantomborder extension.
3. **Firewall approval** — Go to **System Settings → Network → Firewall** and allow Phantomborder to receive incoming connections when prompted.

If you missed any prompt:
- Open **System Settings → Privacy & Security** and scroll to the bottom for pending approval items.
- The menu bar icon shows a warning state (yellow dot) until all permissions are granted.

## Basic Configuration

### 1. Start the Proxy

Click the Phantomborder menu bar icon → **Enable Proxy**. The icon turns green when the transparent proxy is active.

### 2. Configure Firewall Rules

Navigate to **Rules** in the menu bar dropdown:

- **Block List Mode**: Specify domains/IPs to block. All other traffic passes through.
- **Allow List Mode**: Only traffic matching allowed domains/IPs passes through. Everything else is blocked.

Rules support:
- Domain wildcards: `*.tracker.example.com`
- IP ranges: `192.168.1.0/24`
- Ports: `:443`

### 3. Configure Relay Tunnel (Optional)

To route blocked/anonymized traffic through a relay:

1. Click **Tunnel Settings** in the menu.
2. Enter your relay server address (e.g., `relay.example.com:51820`).
3. Select the tunnel protocol (WireGuard, Noise, or custom).
4. Click **Connect**.

### 4. Identity Rotation

Phantomborder can rotate your network identity (MAC address spoofing for local networks, IP rotation via tunnel relay) on a schedule:

1. Click **Identity** in the menu.
2. Set the rotation interval (e.g., every 10 minutes, every hour, manual).
3. Toggle **Auto-rotate** on.

## Verifying Operation

- **Green icon**: Proxy active, tunnel connected (if configured).
- **Yellow icon**: Proxy active but some permissions are missing.
- **Red icon**: Proxy inactive or error state.

Click the icon for a status popover showing:
- Packets intercepted / blocked / tunneled
- Current identity fingerprint
- Active rule count
- Tunnel latency

## Uninstallation

1. Open Phantomborder → **Quit** from the menu bar.
2. Remove the system extension: **System Settings → Privacy & Security → Network Extensions** → remove Phantomborder.
3. Delete the application: drag `Phantomborder.app` from `/Applications` to Trash.
4. (Optional) Remove preferences: `rm -rf ~/Library/Preferences/com.phantomborder.*`

All data is stored locally on your machine. There is no cloud account or remote data to clean up.
