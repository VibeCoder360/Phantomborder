# TunnelEngine

Manages encrypted relay tunnel connections using pluggable protocols.

## Overview

`TunnelEngine` provides a unified interface for establishing and managing encrypted tunnels to relay servers. It supports multiple protocols through the ``RelayProtocol`` interface.

## Topics

### Tunnel Management

- ``TunnelEngine`` — Main engine class that manages tunnel lifecycle, reconnection, and failover.

### Protocol Interface

- ``RelayProtocol`` — Protocol definition that all relay protocols must conform to.
- ``RelayConfig`` — Configuration for establishing a relay connection (server endpoint, protocol type, parameters).
- ``TunnelConnection`` — Represents an active tunnel connection with send/receive capabilities.

### Built-in Protocols

- ``NoiseProtocol`` — Noise Protocol Framework implementation for encrypted tunnels.
- ``WireGuardProtocol`` — WireGuard protocol implementation.

### Configuration

- ``TunnelConfig`` — User-facing tunnel configuration (enabled state, relay address, protocol selection, keepalive settings).
- ``RotationSchedule`` — Schedule for identity rotation during tunnel sessions.

### Errors

- ``TunnelError`` — Errors thrown by tunnel operations (not connected, invalid config, handshake failure).
