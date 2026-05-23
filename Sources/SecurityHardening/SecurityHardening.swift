// SecurityHardening.swift — Phantomborder SecurityHardening
// Facade combining KillSwitch, LeakDetector, and MemoryMonitor.
//
// SPDX-License-Identifier: MIT

import Foundation
import CoreProxy

@available(macOS 15.0, *)
public final class SecurityHardening: Sendable {

    public let killSwitch: KillSwitch
    public let leakDetector: LeakDetector
    public let memoryMonitor: MemoryMonitor

    public init(
        killSwitch: KillSwitch = KillSwitch(),
        leakDetector: LeakDetector = LeakDetector(),
        memoryMonitor: MemoryMonitor = MemoryMonitor()
    ) {
        self.killSwitch = killSwitch
        self.leakDetector = leakDetector
        self.memoryMonitor = memoryMonitor
    }

    /// Run a comprehensive security audit on observed connections.
    public func runSecurityAudit(connections: [ConnectionInfo]) -> SecurityAuditResult {
        let trafficResult = leakDetector.verifyTrafficRouting(connections: connections)
        let killSwitchLeaks = killSwitch.verifyNoLeaks(connections: connections)

        return SecurityAuditResult(
            trafficLeaks: trafficResult.leakedFlows,
            totalFlows: trafficResult.totalFlows,
            proxiedFlows: trafficResult.proxiedFlows,
            directFlows: trafficResult.directFlows,
            killSwitchActive: killSwitch.isBlocking,
            killSwitchSecure: killSwitchLeaks.isEmpty,
            memoryUsageMB: memoryMonitor.currentMemoryMB,
            memoryTrend: memoryMonitor.analyzeTrend()?.trend,
            hasCriticalLeaks: leakDetector.hasCriticalLeaks,
            leakReport: leakDetector.generateReport(),
            isSecure: trafficResult.isSecure && killSwitchLeaks.isEmpty && !leakDetector.hasCriticalLeaks
        )
    }

    public struct SecurityAuditResult: Sendable {
        public let trafficLeaks: [ConnectionInfo]
        public let totalFlows: Int
        public let proxiedFlows: Int
        public let directFlows: Int
        public let killSwitchActive: Bool
        public let killSwitchSecure: Bool
        public let memoryUsageMB: Double
        public let memoryTrend: MemoryMonitor.Trend?
        public let hasCriticalLeaks: Bool
        public let leakReport: String
        public let isSecure: Bool
    }
}
