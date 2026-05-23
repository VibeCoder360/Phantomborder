// module.swift — Phantomborder CoreProxy
// Module declaration and public API re-exports.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

// CoreProxy is a SwiftPM target; no @objc module map needed.
// Public API is exported through the individual files' public declarations.
//
// Public types:
//
//   ProxyProvider:
//     PhantomProxyProvider   — NETransparentProxyProvider subclass
//
//   ConnectionStream:
//     ConnectionStream       — NWConnection wrapper for data relay
//     ConnectionStreamKey    — Hashable key for active connections
//
//   ProviderConfiguration:
//     ProviderConfig         — Codable config struct
//     ProviderConfigStore    — Shared container config read/write
//     TunnelEndpoint         — Remote tunnel endpoint descriptor
//     IdentitySettings       — TLS identity settings
//     TrafficRule            — User-defined flow matching rule
//     LogLevel               — Logging verbosity enum
//
//   TrafficDecision:
//     TrafficDecision        — allow/block/direct enum
//     TrafficDecisionHandler — Protocol for rule evaluation
//     DefaultTrafficDecisionHandler — Default rule evaluator
//
//   FlowMetadata:
//     FlowInfo               — Unified flow metadata struct
//     FlowProtocol           — TCP/UDP enum
//     FlowMetadataExtractor  — NEFlow → FlowInfo extraction
