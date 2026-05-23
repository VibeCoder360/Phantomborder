// CNetworkExtension/shim.h
// Stub header for SPM system library target wrapping macOS NetworkExtension framework.
// The actual framework is linked via module.modulemap's `link framework` directive.
#ifndef CNETWORKEXTENSION_SHIM_H
#define CNETWORKEXTENSION_SHIM_H

// This header exists only so the SPM system library target has something to include.
// All NetworkExtension API is consumed through Swift's `import NetworkExtension`
// and `#if canImport(NetworkExtension)` guards.

#endif
