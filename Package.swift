// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Phantomborder",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "CoreProxy", targets: ["CoreProxy"]),
        .library(name: "TunnelEngine", targets: ["TunnelEngine"]),
        .library(name: "FirewallEngine", targets: ["FirewallEngine"]),
        .library(name: "IdentityRotator", targets: ["IdentityRotator"]),
        .library(name: "SecurityHardening", targets: ["SecurityHardening"]),
    ],
    dependencies: [],
    targets: [
        // MARK: - Library Targets

        .target(
            name: "CoreProxy",
            dependencies: [],
            path: "Sources/CoreProxy",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .target(
            name: "TunnelEngine",
            dependencies: ["CoreProxy"],
            path: "Sources/TunnelEngine",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .target(
            name: "FirewallEngine",
            dependencies: ["CoreProxy"],
            path: "Sources/FirewallEngine",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .target(
            name: "IdentityRotator",
            dependencies: ["CoreProxy"],
            path: "Sources/IdentityRotator",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .target(
            name: "SecurityHardening",
            dependencies: ["CoreProxy"],
            path: "Sources/SecurityHardening",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),

        // MARK: - Test Targets

        .testTarget(
            name: "IntegrationTests",
            dependencies: [
                "CoreProxy",
                "TunnelEngine",
                "FirewallEngine",
                "IdentityRotator",
                "SecurityHardening",
            ],
            path: "Tests/IntegrationTests",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .testTarget(
            name: "SecurityTests",
            dependencies: [
                "CoreProxy",
                "FirewallEngine",
                "SecurityHardening",
            ],
            path: "Tests/SecurityTests",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .testTarget(
            name: "PerformanceTests",
            dependencies: [
                "CoreProxy",
                "TunnelEngine",
                "FirewallEngine",
                "SecurityHardening",
            ],
            path: "Tests/PerformanceTests",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
    ]
)
