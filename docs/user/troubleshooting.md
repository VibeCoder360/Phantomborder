# Phantomborder — Troubleshooting

## Diagnostic Checklist

Run through these steps before filing an issue:

1. **macOS version**: Confirm you're on macOS 15.0+ (`sw_vers`).
2. **Permissions granted**: System Settings → Privacy & Security → Network Extensions → Phantomborder enabled.
3. **Firewall approval**: System Settings → Network → Firewall → Phantomborder allowed.
4. **Icon state**: Green = operational, Yellow = permissions missing, Red = inactive/error.
5. **Logs**: Open Console.app → search for `Phantomborder` to see extension and agent logs.

## Common Issues

### Issue: "System Extension Failed to Load"

**Symptoms**: Menu bar icon is yellow/red, proxy never activates.

**Causes & Fixes**:

| Cause | Fix |
|---|---|
| Extension not approved | System Settings → Privacy & Security → Network Extensions → enable Phantomborder |
| Extension crashed | Open Console.app, filter `PhantomborderExtension`, look for crash logs. Restart from menu: Disable → Enable |
| macOS bug after update | Reboot. If persistent: remove and re-add the extension in System Settings |
| Code signing issue (dev build) | Rebuild with proper signing: `xcodebuild -scheme PhantomborderExtension CODE_SIGN_IDENTITY="Apple Development"` |

### Issue: "All Traffic Blocked — No Internet"

**Symptoms**: Internet stops working after enabling proxy.

**Fix**:
1. Check your active rules. An empty allow-list in allow-list mode blocks everything.
2. Switch to block-list mode (menu → Rules → Mode → Block List).
3. If using allow-list mode, ensure you've added the domains you need (e.g., `*.apple.com` for Apple services).

### Issue: "High CPU Usage"

**Symptoms**: Activity Monitor shows Phantomborder using excessive CPU.

**Causes & Fixes**:

| Cause | Fix |
|---|---|
| Rule evaluation loop | Complex regex rules can cause hot loops. Simplify rules or use exact domain matches instead of regex |
| Large block list | If your block list has > 10,000 entries, consider using a more specific wildcard pattern |
| XPC timeout spiral | Check Console.app for repeated XPC errors. Restart the app and extension |

### Issue: "Tunnel Connection Drops Repeatedly"

**Symptoms**: Tunnel connects then disconnects every few seconds/minutes.

**Fix**:
1. **MTU mismatch**: Try reducing MTU. In Tunnel Settings → Advanced → set MTU to 1280.
2. **NAT timeout**: If behind a NAT, enable keepalive packets (Tunnel Settings → Advanced → Keepalive: 25s).
3. **Server-side issue**: Test relay connectivity with `nc -zv <relay-host> <relay-port>`.
4. **DNS resolution failure**: Ensure the relay hostname resolves. Try using the IP directly.

### Issue: "Rules Not Applying to Specific Traffic"

**Symptoms**: A domain you blocked still appears reachable.

**Fix**:
1. DNS caching: Flush DNS with `sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder`.
2. Rule syntax: Verify the rule matches. `example.com` only matches that domain, not `www.example.com` — use `*.example.com`.
3. App uses IP directly: Some apps bypass DNS and connect to IPs. Add the IP to your rules.
4. App uses its own certificate pinning: This is unrelated to Phantomborder — the app validates the server, not the proxy.

### Issue: "Identity Rotation Not Working"

**Symptoms**: Identity stays the same despite rotation being enabled.

**Fix**:
1. **MAC rotation**: Only affects local network interfaces. If you're on Wi-Fi, you may need to reconnect to the network for the new MAC to take effect.
2. **IP rotation**: Requires the tunnel to be active. IP rotation works by re-establishing the tunnel connection.
3. **Secure Enclave unavailable**: On some Macs (VMs, certain Hackintosh configurations), Secure Enclave is not available. Phantomborder falls back to CryptoKit software keys — rotation still works but with slightly less entropy.

### Issue: "Build Errors from Source"

Common build issues:

```
error: 'NetworkExtension' module not found
```
→ Requires Xcode 16+. Install from developer.apple.com.

```
error: insecure overlay path
```
→ Use `swift package --allow-writing-to-package-directory ...` or set `SWIFT_PACKAGE_ALLOW_WRITING_TO_PACKAGE_DIRECTORY=1`.

```
error: entitlements missing
```
→ Ensure `.entitlements` files are in the target's Code Signing Entitlements build setting.

## Collecting Logs for Bug Reports

To help diagnose issues, collect logs before filing a bug:

```bash
# Collect last 5 minutes of Phantomborder logs
log show --predicate 'processImagePath CONTAINS "Phantomborder"' --last 5m --info --debug > phantomborder-logs.txt

# Collect system extension logs
log show --predicate 'subsystem == "com.phantomborder.extension"' --last 5m > extension-logs.txt

# Collect crash reports
ls -lt ~/Library/Logs/DiagnosticReports/Phantomborder* 2>/dev/null
```

Attach these files to your GitHub issue.

## Getting Help

- **GitHub Issues**: [github.com/VibeCoder360/Phantomborder/issues](https://github.com/VibeCoder360/Phantomborder/issues)
- Include your macOS version, Phantomborder version, and relevant logs.
