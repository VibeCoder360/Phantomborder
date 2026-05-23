# IdentityRotator

Rotates network identities to prevent tracking and fingerprinting.

## Overview

`IdentityRotator` manages periodic rotation of network-facing identifiers including MAC addresses, encryption keys, and HTTP fingerprints. It leverages the Secure Enclave on supported hardware for hardware-backed key generation.

## Topics

### Identity Rotation

- ``IdentityRotator`` — Main rotator class that manages identity rotation on a schedule.
- ``RotationSchedule`` — Schedule configuration (interval, auto/manual mode, rotation types).

### Key Management

- ``IdentityKey`` — Represents a generated identity key pair.
- ``KeyGenerator`` — Generates encryption keys using Secure Enclave (preferred) or CryptoKit (fallback).

### MAC Address Rotation

- ``MACRotator`` — Generates and applies random MAC addresses on network interfaces.
- ``MACAddress`` — Represents a MAC address with generation and validation utilities.

### Fingerprint Rotation

- ``FingerprintRotator`` — Rotates HTTP/TLS fingerprints for tunneled traffic.
- ``BrowserFingerprint`` — Represents a synthetic browser fingerprint (user-agent, TLS ciphers, extensions).

### Events

- ``IdentityRotationEvent`` — Events emitted when an identity rotation occurs.
