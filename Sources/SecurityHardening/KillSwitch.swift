// KillSwitch.swift — Phantomborder SecurityHardening
// Blocks ALL traffic if the tunnel drops. No fallback to direct.
//
// SPDX-License-Identifier: MIT

import Foundation
import CoreProxy

// MARK: - KillSwitch

/// Monitors tunnel health and blocks all traffic if the tunnel drops.
///
/// When activated, the kill switch ensures:
/// - ALL outbound connections are blocked (no direct fallback)
/// - Tunnel maintenance connections (health checks, reconnection) are still allowed
/// - An event is emitted on the CoreProxy event bus
/// - Blocked connection count is tracked
@available(macOS 15.0, *)
public final class KillSwitch: Sendable {

    public enum State: String, Sendable {
        case inactive     // Tunnel is up, kill switch not needed
        case monitoring   // Tunnel is up, kill switch is armed
        case activated    // Tunnel is down, ALL traffic blocked
        case userDisabled // User manually disabled kill switch (UNSAFE)
    }

    // MARK: - State

    private var _state: State = .inactive
    private let lock = NSLock()
    private var _reason: String?
    private var _blockedConnectionCount: UInt64 = 0

    public var currentState: State {
        lock.withLock { _state }
    }

    public var isBlocking: Bool {
        lock.withLock { _state == .activated }
    }

    public var reason: String? {
        lock.withLock { _reason }
    }

    public var connectionsBlocked: UInt64 {
        lock.withLock { _blockedConnectionCount }
    }

    // MARK: - Control

    /// Arm the kill switch to monitor tunnel health.
    public func arm() {
        lock.withLock { _state = .monitoring }
    }

    /// Activate the kill switch immediately (e.g., on tunnel drop).
    public func activate(reason: String = "Tunnel connection lost") {
        lock.withLock {
            _state = .activated
            _reason = reason
            _blockedConnectionCount = 0
        }
        CoreProxy.emit(.killSwitchActivated(reason: reason))
    }

    /// Deactivate when tunnel is re-established.
    public func deactivate() {
        lock.withLock {
            _state = .monitoring
            _reason = nil
        }
    }

    /// User explicitly disables kill switch (unsafe).
    public func userDisable() {
        lock.withLock {
            _state = .userDisabled
            _reason = "User disabled"
        }
    }

    /// Reset to inactive (on full app shutdown).
    public func reset() {
        lock.withLock {
            _state = .inactive
            _reason = nil
            _blockedConnectionCount = 0
        }
    }

    // MARK: - Traffic Evaluation

    /// Check if a connection should be blocked.
    /// Returns true if kill switch is active and this is not a tunnel maintenance connection.
    public func shouldBlock(connection: ConnectionInfo, isTunnelConnection: Bool = false) -> Bool {
        let st = lock.withLock { _state }
        guard st == .activated else { return false }

        // Always allow tunnel maintenance connections
        if isTunnelConnection { return false }

        lock.withLock { _blockedConnectionCount += 1 }
        return true
    }

    /// Verify that no unproxied connections leaked past the kill switch.
    /// Returns connections that were not properly handled (unproxied while active).
    public func verifyNoLeaks(connections: [ConnectionInfo]) -> [ConnectionInfo] {
        let st = lock.withLock { _state }
        guard st == .activated else { return [] }

        return connections.filter { !$0.isProxied }
    }
}
