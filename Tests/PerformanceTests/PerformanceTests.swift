// PerformanceTests.swift — Phantomborder Performance Tests
// Benchmark latency overhead, throughput, stress test, memory monitoring.
//
// SPDX-License-Identifier: MIT

import XCTest
import Foundation
import CoreProxy
import TunnelEngine
import FirewallEngine
@testable import SecurityHardening

// MARK: - Test 7: Performance Benchmarks

final class PerformanceBenchmarkTests: XCTestCase {

    var firewall: FirewallEngine!

    override func setUp() {
        firewall = FirewallEngine(defaultAction: .block)
        firewall.addRule(FirewallRule(
            name: "Allow HTTPS",
            action: .allow,
            matchType: .port,
            pattern: "443"
        ))
        firewall.addRule(FirewallRule(
            name: "Block ads",
            action: .block,
            matchType: .domain,
            pattern: "doubleclick.net"
        ))
    }

    // 7a. Firewall rule evaluation latency
    func testFirewallEvaluationLatency() {
        // Load enough rules to be realistic
        firewall.loadPreset(.ads)
        firewall.loadPreset(.trackers)

        let connection = ConnectionInfo(
            remoteEndpoint: "example.com:443",
            resolvedDomain: "example.com"
        )

        // Warm up
        for _ in 0..<100 {
            _ = firewall.evaluate(connection: connection)
        }

        // Measure
        let start = CFAbsoluteTimeGetCurrent()
        let iterations = 100_000
        for _ in 0..<iterations {
            _ = firewall.evaluate(connection: connection)
        }
        let elapsed = CFAbsoluteTimeGetCurrent() - start

        let perEvaluation = (elapsed / Double(iterations)) * 1_000_000  // microseconds
        XCTAssertLessThan(perEvaluation, 100, "Rule evaluation should be < 100μs")
    }

    // 7b. Kill switch evaluation latency
    func testKillSwitchEvaluationLatency() {
        let ks = KillSwitch()
        ks.arm()
        ks.activate(reason: "Test")

        let connection = ConnectionInfo(remoteEndpoint: "example.com:443")

        let start = CFAbsoluteTimeGetCurrent()
        let iterations = 100_000
        for _ in 0..<iterations {
            _ = ks.shouldBlock(connection: connection)
        }
        let elapsed = CFAbsoluteTimeGetCurrent() - start

        let perCheck = (elapsed / Double(iterations)) * 1_000_000
        XCTAssertLessThan(perCheck, 50, "Kill switch check should be < 50μs")
    }

    // 7c. Memory snapshot performance
    func testMemorySnapshotPerformance() {
        let monitor = MemoryMonitor()

        let start = CFAbsoluteTimeGetCurrent()
        let iterations = 1_000
        for _ in 0..<iterations {
            _ = monitor.takeSnapshot()
        }
        let elapsed = CFAbsoluteTimeGetCurrent() - start

        let perSnapshot = (elapsed / Double(iterations)) * 1_000
        XCTAssertLessThan(perSnapshot, 500, "Snapshot should be < 500ms")
    }
}

// MARK: - Test 7: Stress Test Concurrent Connections

final class StressTests: XCTestCase {

    // 7d. Concurrent firewall evaluation
    func testConcurrentFirewallEvaluation() async throws {
        let firewall = FirewallEngine(defaultAction: .block)
        firewall.addRule(FirewallRule(name: "Allow HTTPS", action: .allow, matchType: .port, pattern: "443"))

        let numTasks = 1000
        let connections = (0..<numTasks).map { i in
            ConnectionInfo(
                remoteEndpoint: "host\(i).example.com:\(i % 2 == 0 ? 443 : 80)",
                resolvedDomain: "host\(i).example.com"
            )
        }

        // Evaluate concurrently
        await withTaskGroup(of: Void.self) { group in
            for conn in connections {
                group.addTask {
                    @Sendable let fw = firewall
                    _ = fw.evaluate(connection: conn)
                }
            }
            for await _ in group {}
        }

        // Verify stats are consistent
        let stats = firewall.getStats()
        XCTAssertEqual(stats.allowed + stats.blocked, numTasks)
    }

    // 7e. Concurrent kill switch checks
    func testConcurrentKillSwitch() async throws {
        let killSwitch = KillSwitch()
        killSwitch.arm()
        killSwitch.activate(reason: "Stress test")

        let numTasks = 10_000
        var blockedCount = 0

        await withTaskGroup(of: Bool.self) { group in
            for _ in 0..<numTasks {
                group.addTask {
                    @Sendable let ks = killSwitch
                    return ks.shouldBlock(connection: ConnectionInfo(remoteEndpoint: "x.com:443"))
                }
            }
            for await blocked in group {
                if blocked { blockedCount += 1 }
            }
        }

        XCTAssertEqual(blockedCount, numTasks)
    }

    // 7f. Concurrent identity rotation
    func testConcurrentIdentityRotation() async throws {
        let rotator = IdentityRotator()
        let endpoints = (0..<20).map { i in
            ProxyEndpoint(host: "relay\(i).example.com", port: 443, region: "r\(i)")
        }
        let config = PhantomProxyConfig(
            proxyEndpoints: endpoints,
            rotationPolicy: RotationPolicy(strategy: .perRequest, interval: 1)
        )
        rotator.configure(endpoints: endpoints, config: config)

        // Simulate 1000 concurrent requests
        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<1000 {
                group.addTask {
                    @Sendable let r = rotator
                    _ = r.currentEndpoint()
                }
            }
            for await _ in group {}
        }

        XCTAssertGreaterThan(rotator.totalRotations, 0)
    }
}

// MARK: - Test 8: Memory Leak Detection

final class MemoryLeakTests: XCTestCase {

    // 8a. Memory monitor baseline
    func testMemoryMonitorBaseline() {
        let monitor = MemoryMonitor(warningThresholdMB: 100, criticalThresholdMB: 200)

        for _ in 0..<10 {
            monitor.takeSnapshot()
        }

        XCTAssertGreaterThanOrEqual(monitor.currentMemoryMB, 0)
        XCTAssertGreaterThanOrEqual(monitor.peakMemory, 0)
        XCTAssertFalse(monitor.isWarning)
    }

    // 8b. Memory trend analysis
    func testMemoryTrendAnalysis() {
        let monitor = MemoryMonitor()

        // Not enough data → nil
        XCTAssertNil(monitor.analyzeTrend())

        // Take enough snapshots
        for _ in 0..<15 {
            monitor.takeSnapshot()
        }

        let trend = monitor.analyzeTrend()
        XCTAssertNotNil(trend)
        // In a test, memory should be stable
        XCTAssertEqual(trend?.trend, .stable)
    }

    // 8c. Snapshot count bounded
    func testSnapshotCountBounded() {
        let monitor = MemoryMonitor()

        for _ in 0..<2000 {
            monitor.takeSnapshot()
        }

        let snapshots = monitor.getSnapshots()
        XCTAssertLessThanOrEqual(snapshots.count, 1000)
    }

    // 8d. Monitor reset
    func testMonitorReset() {
        let monitor = MemoryMonitor()
        for _ in 0..<10 {
            monitor.takeSnapshot()
        }

        monitor.reset()
        XCTAssertTrue(monitor.getSnapshots().isEmpty)
        XCTAssertEqual(monitor.peakMemory, 0)
    }

    // 8e. Threshold checks
    func testThresholdChecks() {
        let monitor = MemoryMonitor(warningThresholdMB: 1, criticalThresholdMB: 100000)

        // The process RSS is almost certainly > 1 MB
        monitor.takeSnapshot()
        XCTAssertTrue(monitor.isWarning)
        XCTAssertFalse(monitor.isCritical)
    }
}
