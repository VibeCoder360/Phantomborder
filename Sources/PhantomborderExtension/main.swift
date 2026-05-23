// PhantomborderExtension/main.swift — Phantomborder
// System extension entry point.
//
// The Network Extension framework instantiates the provider class specified
// in the extension's Info.plist (NSExtensionPrincipalClass). For the
// transparent proxy, this is PhantomProxyProvider from CoreProxy.
//
// PhantomProxyProvider handles:
//   - Intercepting all outbound TCP/UDP connections
//   - Evaluating flows against firewall rules (ALLOW / BLOCK / DIRECT)
//   - Streaming proxied data via NWConnection
//   - Reading live config from the shared app group container
//
// No additional code is needed here — the provider lifecycle is managed
// by the Network Extension framework automatically.
//
// SPDX-License-Identifier: MIT
// Copyright © 2025 Phantomborder Contributors.

import CoreProxy

// The principal class (PhantomProxyProvider) is loaded by NEFramework
// via the NSExtensionPrincipalClass key in Info.plist.
print("[Phantomborder] Extension loaded — awaiting provider instantiation by NEFramework")
