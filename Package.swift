// swift-tools-version: 6.0
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "Phantomborder",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "CoreProxy", targets: ["CoreProxy"]),
        .library(name: "TunnelEngine", targets: ["TunnelEngine"]),
        .library(name: "FirewallEngine", targets: ["FirewallEngine"]),
        .library(name: "IdentityRotator", targets: ["IdentityRotator"]),
        .library(name: "UI", targets: ["UI"]),
        .executable(name: "PhantomborderAgent", targets: ["PhantomborderAgent"]),
        .executable(name: "PhantomborderExtension", targets: ["PhantomborderExtension"]),
    ],
    targets: [
        // System library shim for NetworkExtension framework
        .systemLibrary(
            name: "CNetworkExtension",
            path: "Sources/CNetworkExtension",
            pkgConfig: nil,
            providers: []
        ),

        // Core: Transparent proxy provider, connection streaming, config store
        .target(
            name: "CoreProxy",
            dependencies: ["CNetworkExtension"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),

        // Tunnel: Encrypted relay connection management
        .target(
            name: "TunnelEngine",
            dependencies: ["CoreProxy"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),

        // Firewall: Rule matching engine
        .target(
            name: "FirewallEngine",
            dependencies: ["CoreProxy"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),

        // Identity: Key generation, rotation, secure storage
        .target(
            name: "IdentityRotator",
            dependencies: [],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),

        // UI: SwiftUI menu-bar agent interface
        .target(
            name: "UI",
            dependencies: ["CoreProxy", "FirewallEngine", "IdentityRotator"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),

        // Executable: Menu-bar agent app
        .executableTarget(
            name: "PhantomborderAgent",
            dependencies: ["UI", "CoreProxy", "FirewallEngine", "IdentityRotator"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),

        // Executable: System extension (transparent proxy provider)
        .executableTarget(
            name: "PhantomborderExtension",
            dependencies: ["CoreProxy", "TunnelEngine", "FirewallEngine"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),

        // Tests
        .testTarget(
            name: "CoreProxyTests",
            dependencies: ["CoreProxy"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "TunnelEngineTests",
            dependencies: ["TunnelEngine", "CoreProxy"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "FirewallEngineTests",
            dependencies: ["FirewallEngine", "CoreProxy"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "IdentityRotatorTests",
            dependencies: ["IdentityRotator"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
