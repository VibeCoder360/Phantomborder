# CoreProxy

The transparent proxy provider that intercepts network traffic at the system level.

## Overview

`CoreProxy` implements ``NETransparentProxyProvider`` to intercept TCP and UDP connections on macOS. It communicates with the main app via XPC to receive firewall rules and tunnel configuration, and reports traffic statistics back.

## Topics

### Proxy Provider

- ``PhantomProxyProvider`` — The main NETransparentProxyProvider subclass that handles traffic interception.

### XPC Communication

- ``PhantomProxyConfig`` — Configuration object passed from the main app to the extension.
- ``TrafficStats`` — Aggregate traffic statistics reported from extension to app.

### Connection Handling

- ``ConnectionHandler`` — Processes individual intercepted connections, applies rules, and routes traffic.
- ``ConnectionEvent`` — Events reported for intercepted connections (blocked, allowed, tunneled).
