// MemoryMonitor.swift — Phantomborder SecurityHardening
// Monitors process memory for leak detection in long-running daemon.
//
// SPDX-License-Identifier: MIT

import Foundation
import Darwin

// MARK: - MemoryMonitor

/// Monitors memory usage over time to detect leaks in the long-running daemon.
///
/// Features:
/// - Periodic RSS measurement via mach_task_basic_info
/// - Growth rate analysis (MB/hour)
/// - Configurable warning/critical thresholds
/// - Bounded snapshot history (max 1000)
public final class MemoryMonitor: Sendable {

    public struct MemorySnapshot: Sendable {
        public let timestamp: Date
        public let usedMB: Double
        public let rssMB: Double
    }

    public enum Trend: String, Sendable {
        case stable          // < 0.5 MB/hr
        case slowGrowth      // 0.5–5 MB/hr
        case moderateGrowth  // 5–50 MB/hr
        case leakSuspected   // > 50 MB/hr
    }

    // MARK: - State

    private var snapshots: [MemorySnapshot] = []
    private var peakMemoryMB: Double = 0
    private let lock = NSLock()
    private let warningThresholdMB: Double
    private let criticalThresholdMB: Double

    public var currentMemoryMB: Double {
        lock.withLock { snapshots.last?.usedMB ?? 0 }
    }

    public var peakMemory: Double {
        lock.withLock { peakMemoryMB }
    }

    public var isWarning: Bool {
        lock.withLock { (snapshots.last?.usedMB ?? 0) >= warningThresholdMB }
    }

    public var isCritical: Bool {
        lock.withLock { (snapshots.last?.usedMB ?? 0) >= criticalThresholdMB }
    }

    // MARK: - Init

    public init(
        warningThresholdMB: Double = 256,
        criticalThresholdMB: Double = 512
    ) {
        self.warningThresholdMB = warningThresholdMB
        self.criticalThresholdMB = criticalThresholdMB
    }

    // MARK: - Snapshot

    /// Take a single memory snapshot.
    @discardableResult
    public func takeSnapshot() -> MemorySnapshot {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
        let result = withUnsafeMutablePointer(to: &info) { infoPtr in
            infoPtr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { ptr in
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), ptr, &count)
            }
        }

        let rssMB: Double
        if result == KERN_SUCCESS {
            rssMB = Double(info.resident_size) / 1024 / 1024
        } else {
            rssMB = 0
        }

        let snapshot = MemorySnapshot(
            timestamp: Date(),
            usedMB: rssMB,
            rssMB: rssMB
        )

        lock.withLock {
            snapshots.append(snapshot)
            if rssMB > peakMemoryMB {
                peakMemoryMB = rssMB
            }
            if snapshots.count > 1000 {
                snapshots.removeFirst(snapshots.count - 1000)
            }
        }

        return snapshot
    }

    // MARK: - Leak Analysis

    /// Analyze memory trend for leaks.
    /// Returns growth rate in MB/hour, or nil if insufficient data.
    public func analyzeTrend() -> (growthRateMBPerHour: Double, trend: Trend)? {
        let snaps = lock.withLock { snapshots }
        guard snaps.count >= 10 else { return nil }

        let first = snaps.first!
        let last = snaps.last!
        let elapsed = last.timestamp.timeIntervalSince(first.timestamp)
        guard elapsed > 0 else { return nil }

        let growth = last.usedMB - first.usedMB
        let hours = elapsed / 3600
        let rate = growth / hours

        let trend: Trend
        if rate < 0.5 {
            trend = .stable
        } else if rate < 5 {
            trend = .slowGrowth
        } else if rate < 50 {
            trend = .moderateGrowth
        } else {
            trend = .leakSuspected
        }

        return (growthRateMBPerHour: rate, trend: trend)
    }

    public func getSnapshots() -> [MemorySnapshot] {
        lock.withLock { snapshots }
    }

    public func reset() {
        lock.withLock {
            snapshots.removeAll()
            peakMemoryMB = 0
        }
    }
}
