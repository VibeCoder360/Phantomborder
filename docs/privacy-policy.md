# Phantomborder Privacy Policy

**Effective Date**: May 22, 2026  
**Last Updated**: May 22, 2026

---

## Summary

Phantomborder collects **zero data** about its users. The application is designed as a zero-telemetry tool. All processing happens locally on your Mac. No information is sent to Phantomborder's developers, any third-party analytics service, or any remote server operated by the project.

## Data Collection

**We do not collect, store, transmit, or process any of the following:**

- Personal information (name, email, IP address, location)
- Network traffic content or metadata
- Browsing history, DNS queries, or connection logs
- Device identifiers, hardware fingerprints, or usage statistics
- Crash reports or diagnostic data
- Analytics or telemetry of any kind

## Data Storage

All data stored by Phantomborder resides **exclusively on your local device**:

| Data | Storage | Encryption |
|---|---|---|
| Firewall rules | Local SQLite database (~/Library/Application Support/Phantomborder/) | Encrypted at rest (SQLCipher) |
| Relay configuration | Local SQLite database | Encrypted at rest |
| Identity rotation schedule | Local SQLite database | Encrypted at rest |
| Traffic counters (packets blocked/tunneled, no destinations) | Local SQLite database | Encrypted at rest |
| Encryption keys | Secure Enclave (Apple Silicon) or Keychain (Intel) | Hardware/software-backed |
| System preferences | macOS defaults system | System-managed |

Phantomborder does **not** include any cloud sync, backup, or remote storage mechanism.

## Network Activity

Phantomborder's own network activity is limited to:

1. **Relay tunnel connections** — Only when you explicitly configure and connect to a relay server you control. Phantomborder does not operate its own relay infrastructure.
2. **No outbound connections** — Phantomborder makes no connections to any server operated by the project, including no update checks, no license validation, and no usage reporting.

Phantomborder does not contact any third-party servers for any purpose.

## Third-Party Services

Phantomborder does not use any third-party services, SDKs, or frameworks that could transmit data externally:

- No analytics SDKs (no Firebase, Mixpanel, Amplitude, etc.)
- No crash reporting services (no Crashlytics, Sentry, etc.)
- No ad networks or attribution frameworks
- No social media SDKs
- No cloud storage or sync services

## Data Retention

Since no user data is collected or transmitted, there is nothing to retain. Data stored on your device persists until you delete it or uninstall the application.

## Children's Privacy

Phantomborder does not knowingly collect information from children. Since no data is collected from anyone, this section is affirmatively satisfied.

## Your Rights

Because Phantomborder does not collect personal data, there are no records to access, correct, delete, or port. You have full control over all data stored on your device:

- **Access**: All stored data is in `~/Library/Application Support/Phantomborder/` and Keychain.
- **Delete**: Delete the database files or uninstall the app.
- **Export**: Copy the database files for your own use.

## Changes to This Policy

If the privacy practices of Phantomborder ever change, this policy will be updated with a new effective date. Given the zero-telemetry architecture, material changes are highly unlikely.

## Contact

- **Project**: [github.com/VibeCoder360/Phantomborder](https://github.com/VibeCoder360/Phantomborder)
- **Issues**: [github.com/VibeCoder360/Phantomborder/issues](https://github.com/VibeCoder360/Phantomborder/issues)
- **Email**: [GitHub profile contact](https://github.com/VibeCoder360)

---

*This privacy policy reflects the design of Phantomborder as a zero-telemetry, locally-operated tool. The application's architecture makes it technically incapable of collecting or transmitting user data to any remote server.*
