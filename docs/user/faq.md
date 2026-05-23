# Phantomborder — FAQ

## General

### What is Phantomborder?

Phantomborder is a macOS menu-bar application that acts as an anonymizing firewall. It intercepts your network traffic at the OS level, applies firewall rules you define, and can route selected traffic through encrypted relay tunnels with automatic identity rotation.

### What does "zero-telemetry" mean?

Phantomborder sends no data to any server operated by the project. There are no analytics, no crash reporters, no phone-home mechanisms. All configuration, rules, and state are stored exclusively on your local machine using encrypted SQLite databases.

### Is Phantomborder open source?

Yes. Phantomborder is released under the MIT License. Source code is available at [GitHub](https://github.com/VibeCoder360/Phantomborder).

### Does Phantomborder work on older macOS versions?

Phantomborder requires macOS 15.0 (Sequoia) or later. This is due to dependencies on the `Tab` API and modern Network Extension features introduced in macOS 15.

## Privacy & Security

### Does Phantomborder log my traffic?

No. Phantomborder does not store, log, or transmit the content of your network traffic. The only data persisted is:
- Firewall rules you configure
- Relay server configuration
- Identity rotation schedule
- Aggregate counters (packets blocked/tunneled — no destination or content)

### Who can see my traffic?

- **Without tunnel**: Your traffic is visible to your ISP and local network, same as any direct connection — but firewall rules still block domains/IPs you specify.
- **With tunnel relay**: Traffic routed through the tunnel is encrypted end-to-end using the Noise Protocol. Your ISP sees encrypted packets to the relay server. The relay server (which you choose and control) decrypts and forwards traffic.

Phantomborder never acts as a man-in-the-middle for your traffic.

### How secure is the identity rotation?

Identity rotation uses Secure Enclave-backed key generation where available (Apple Silicon Macs). On Intel Macs, CryptoKit provides software-backed keys. Rotation includes:
- Local network MAC address randomization (per-session)
- IP rotation via tunnel relay reconnection
- User-Agent and fingerprint rotation for tunneled HTTP(S) traffic

Identity data never leaves your machine.

## Functionality

### Does Phantomborder replace my VPN?

No. Phantomborder is a firewall and traffic management tool, not a VPN. It can complement a VPN by providing additional rule-based filtering. The tunnel relay feature is for routing specific traffic through your own relay server — it is not a consumer VPN service.

### Can I use Phantomborder with a VPN?

Yes. Phantomborder's transparent proxy operates at the application layer and can coexist with VPNs. However, the interaction depends on VPN configuration:
- **VPN tunnels all traffic**: Phantomborder sees VPN-encrypted packets. Rules based on destination domain will not work (the destination is the VPN server).
- **Split-tunnel VPN**: Phantomborder can filter non-VPN traffic normally.

### Does Phantomborder affect system performance?

The impact is minimal. The transparent proxy adds < 1ms latency to intercepted traffic. CPU usage is typically < 1% during normal operation. Memory usage is ~30-50 MB for the menu bar app and ~15-25 MB for the system extension.

### Can I block specific apps?

Phantomborder filters by network destination (domain, IP, port), not by application. To block an app, identify the domains/IPs it connects to and add them to your block list.

## Troubleshooting

### Phantomborder isn't intercepting traffic

1. Check the menu bar icon — it should be green.
2. Verify the system extension is approved: **System Settings → Privacy & Security → Network Extensions**.
3. Try toggling the proxy off and on from the menu.

### My internet stopped working after enabling Phantomborder

You likely have an overly restrictive allow-list rule active. Switch to block-list mode or add `*` to your allow list temporarily to restore connectivity.

### The tunnel won't connect

1. Verify the relay server address is correct and reachable.
2. Check that your firewall (macOS or external) allows outbound connections to the relay port.
3. If using WireGuard, ensure the preshared key and peer configuration match the server.

### Menu bar icon is yellow

One or more system permissions are not granted. Click the icon to see which permission is missing and follow the prompt to grant it.
