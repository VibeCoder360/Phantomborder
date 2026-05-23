// DNSLeakPreventor.swift — Prevents DNS leaks by routing DNS through DoH/DoT via tunnel
// Intercepts plaintext DNS (port 53) and redirects to encrypted resolvers

import Foundation
import Network
import CoreProxy

/// Errors during DNS resolution or leak prevention
public enum DNSLeakError: Error, Sendable, LocalizedError {
    case noResolversAvailable
    case resolutionFailed(domain: String, error: String)
    case tunnelNotAvailable
    case responseParseError
    case resolverUnreachable(resolver: DNSResolver)

    public var errorDescription: String? {
        switch self {
        case .noResolversAvailable:
            return "No DNS resolvers configured"
        case .resolutionFailed(let domain, let error):
            return "DNS resolution failed for \(domain): \(error)"
        case .tunnelNotAvailable:
            return "Tunnel not available for DNS routing"
        case .responseParseError:
            return "Failed to parse DNS response"
        case .resolverUnreachable(let r):
            return "DNS resolver unreachable: \(r.hostname):\(r.port)"
        }
    }
}

/// DNS query result
public struct DNSResult: Sendable {
    public let domain: String
    public let addresses: [String]
    public let ttl: UInt32
    public let resolverID: UUID
    public let responseTimeMs: Double
    public let queryType: DNSQueryType

    public init(
        domain: String,
        addresses: [String],
        ttl: UInt32 = 300,
        resolverID: UUID,
        responseTimeMs: Double,
        queryType: DNSQueryType = .A
    ) {
        self.domain = domain
        self.addresses = addresses
        self.ttl = ttl
        self.resolverID = resolverID
        self.responseTimeMs = responseTimeMs
        self.queryType = queryType
    }
}

/// DNS query types
public enum DNSQueryType: String, Sendable {
    case A = "A"           // IPv4
    case AAAA = "AAAA"     // IPv6
    case CNAME = "CNAME"
    case MX = "MX"
    case TXT = "TXT"
    case NS = "NS"
}

/// Actor that manages DNS leak prevention
public actor DNSLeakPreventor: Sendable {
    // MARK: - State

    /// Available DoH/DoT resolvers
    private var resolvers: [DNSResolver]

    /// Currently active resolver
    private var currentResolver: DNSResolver?

    /// DNS cache to reduce resolver round-trips
    private var cache: OrderedDictionary<String, CachedDNSResult> = [:]

    /// Maximum cache entries
    private var maxCacheSize: Int

    /// Whether to enforce DNS routing through tunnel
    private var enforceTunnelDNS: Bool

    /// Block plaintext DNS (port 53) outside tunnel
    private var blockPlaintextDNS: Bool

    /// Callback for rotation events
    private var onResolverChange: (@Sendable (UUID, UUID?) -> Void)?

    /// Connection factory for creating actual DNS connections
    private var connectionFactory: (@Sendable (DNSResolver) async throws -> NWConnection)?

    // MARK: - Cache

    private struct CachedDNSResult: Sendable {
        let result: DNSResult
        let expiresAt: Date
        let createdAt: Date

        var isExpired: Bool {
            Date() > expiresAt
        }
    }

    // MARK: - Init

    public init(
        resolvers: [DNSResolver] = [.cloudflare, .quad9, .google],
        maxCacheSize: Int = 1000,
        enforceTunnelDNS: Bool = true,
        blockPlaintextDNS: Bool = true,
        onResolverChange: (@Sendable (UUID, UUID?) -> Void)? = nil
    ) {
        self.resolvers = resolvers
        self.maxCacheSize = maxCacheSize
        self.enforceTunnelDNS = enforceTunnelDNS
        self.blockPlaintextDNS = blockPlaintextDNS
        self.onResolverChange = onResolverChange
        self.currentResolver = resolvers.randomElement()

        // Register default resolvers health
    }

    // MARK: - Configuration

    /// Update resolver list
    public func updateResolvers(_ resolvers: [DNSResolver]) {
        guard !resolvers.isEmpty else { return }
        self.resolvers = resolvers
        if currentResolver == nil || !resolvers.contains(where: { $0.id == currentResolver!.id }) {
            cycleResolver(trigger: .manual)
        }
    }

    /// Set connection factory for actual DNS resolution
    public func setConnectionFactory(
        _ factory: @escaping @Sendable (DNSResolver) async throws -> NWConnection
    ) {
        self.connectionFactory = factory
    }

    /// Get firewall rules that should be injected to block plaintext DNS leaks
    /// These rules block port 53 traffic outside the tunnel
    public func getLeakPreventionRules() -> [String] {
        guard blockPlaintextDNS else { return [] }

        return [
            // Block all plaintext DNS (port 53) to prevent leaks
            "DENY udp dst_port:53",    // Block UDP DNS
            "DENY tcp dst_port:53",    // Block TCP DNS (fallback)
        ]
    }

    /// Check if a flow should be intercepted for DNS leak prevention
    /// Returns true if this looks like a DNS query
    public func shouldIntercept(destinationHost: String, destinationPort: UInt16) -> Bool {
        guard blockPlaintextDNS else { return false }
        return destinationPort == 53
    }

    // MARK: - Resolution

    /// Resolve a domain using the current encrypted resolver
    public func resolve(
        domain: String,
        queryType: DNSQueryType = .A
    ) async throws -> DNSResult {
        // Check cache first
        let cacheKey = "\(domain)_\(queryType.rawValue)"
        if let cached = cache[cacheKey], !cached.isExpired {
            return cached.result
        }

        // Cycle resolver if current is nil
        if currentResolver == nil {
            cycleResolver(trigger: .manual)
        }

        guard let resolver = currentResolver else {
            throw DNSLeakError.noResolversAvailable
        }

        let startTime = Date()

        // Perform actual resolution
        let addresses: [String]
        let ttl: UInt32

        switch resolver.type {
        case .doh:
            (addresses, ttl) = try await resolveDoH(
                domain: domain,
                queryType: queryType,
                resolver: resolver
            )
        case .dot:
            (addresses, ttl) = try await resolveDoT(
                domain: domain,
                queryType: queryType,
                resolver: resolver
            )
        }

        let responseTimeMs = Date().timeIntervalSince(startTime) * 1000

        let result = DNSResult(
            domain: domain,
            addresses: addresses,
            ttl: ttl,
            resolverID: resolver.id,
            responseTimeMs: responseTimeMs,
            queryType: queryType
        )

        // Cache the result
        cacheResult(key: cacheKey, result: result, ttl: ttl)

        return result
    }

    /// Check if an IP address is a DNS resolver (to prevent DNS loop)
    public func isResolverAddress(_ address: String) -> Bool {
        for resolver in resolvers {
            if let bootstrap = resolver.bootstrapIP, bootstrap == address {
                return true
            }
        }
        return false
    }

    /// Get the current resolver
    public func getCurrentResolver() -> DNSResolver? {
        return currentResolver
    }

    // MARK: - Resolver Cycling

    /// Cycle to a different resolver
    @discardableResult
    public func cycleResolver(trigger: RotationEvent.RotationTrigger = .manual) -> DNSResolver {
        let oldID = currentResolver?.id

        // Pick a different resolver
        let others = resolvers.filter { $0.id != oldID }
        currentResolver = others.randomElement() ?? resolvers.randomElement()

        if let newResolver = currentResolver {
            onResolverChange?(newResolver.id, oldID)
        }

        return currentResolver!
    }

    /// Clear DNS cache
    public func clearCache() {
        cache.removeAll()
    }

    /// Get cache statistics
    public func getCacheStats() -> (count: Int, max: Int) {
        return (cache.count, maxCacheSize)
    }

    // MARK: - DoH Resolution (RFC 8484)

    private func resolveDoH(
        domain: String,
        queryType: DNSQueryType,
        resolver: DNSResolver
    ) async throws -> (addresses: [String], ttl: UInt32) {
        // Build DoH URL
        let path = resolver.path ?? "/dns-query"
        let urlString = "https://\(resolver.hostname):\(resolver.port)\(path)?name=\(domain)&type=\(queryType.rawValue)"

        guard let url = URL(string: urlString) else {
            throw DNSLeakError.resolutionFailed(domain: domain, error: "Invalid DoH URL")
        }

        var request = URLRequest(url: url)
        request.setValue("application/dns-json", forHTTPHeaderField: "Accept")
        request.httpMethod = "GET"
        request.timeoutInterval = 5

        // Use URLSession with custom resolver endpoint routing
        // The connection should go through the tunnel
        let sessionConfig = URLSessionConfiguration.ephemeral
        if let bootstrapIP = resolver.bootstrapIP {
            // Route to specific IP to avoid DNS loop
            sessionConfig.connectionProxyDictionary = [
                kCFProxyTypeHTTPKey as String: "http://\(bootstrapIP):\(resolver.port)"
            ]
        }

        let session = URLSession(configuration: sessionConfig)
        let (data, response) = try await session.data(from: request)

        guard let httpResponse = response as? HTTPURLResponse,
              httpResponse.statusCode == 200 else {
            throw DNSLeakError.resolutionFailed(domain: domain, error: "DoH HTTP error")
        }

        // Parse JSON response (RFC 8484 JSON format)
        return try parseDNSJSON(data: data, domain: domain)
    }

    /// Parse DNS JSON response (RFC 8484)
    private func parseDNSJSON(data: Data, domain: String) throws -> (addresses: [String], ttl: UInt32) {
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        guard let answers = json?["Answer"] as? [[String: Any]] else {
            throw DNSLeakError.responseParseError
        }

        var addresses: [String] = []
        var minTTL: UInt32 = 300

        for answer in answers {
            guard let name = answer["name"] as? String,
                  name == domain || name.hasSuffix(".\(domain)"),
                  let type = answer["type"] as? Int else { continue }

            // Type 1 = A record, Type 28 = AAAA record
            guard type == 1 || type == 28 else { continue }

            if let data = answer["data"] as? String {
                addresses.append(data)
            }

            if let ttl = answer["TTL"] as? UInt32 {
                minTTL = min(minTTL, ttl)
            }
        }

        return (addresses, minTTL)
    }

    // MARK: - DoT Resolution (RFC 7858)

    private func resolveDoT(
        domain: String,
        queryType: DNSQueryType,
        resolver: DNSResolver
    ) async throws -> (addresses: [String], ttl: UInt32) {
        // Build DNS wire-format query
        let queryData = buildDNSQuery(domain: domain, queryType: queryType)

        // Create TLS connection to resolver
        let targetHost = resolver.bootstrapIP ?? resolver.hostname
        let endpointHost = NWEndpoint.Host(resolver.hostname)
        let port = NWEndpoint.Port(rawValue: UInt16(resolver.port))!

        let tlsOptions = NWProtocolTLS.Options()
        // Skip certificate verification for DoT when using bootstrap IP
        // (real implementation would verify the certificate matches hostname)

        let parameters = NWParameters.tcp
        parameters.defaultProtocolStack.transportProtocol = NWProtocolTCP.Options()

        let connection = NWConnection(
            host: endpointHost,
            port: port,
            using: parameters
        )

        // In a real implementation, we'd establish TLS, send the query,
        // and parse the response. For now, return a placeholder.
        // This would be implemented with full DNS wire format parsing.

        throw DNSLeakError.resolutionFailed(
            domain: domain,
            error: "DoT resolution requires tunnel connection — not available in this context"
        )
    }

    // MARK: - DNS Wire Format

    /// Build a DNS query message in wire format
    private func buildDNSQuery(domain: String, queryType: DNSQueryType) -> Data {
        var data = Data()

        // Header (12 bytes)
        let transactionID = UInt16.random(in: 0x0001...0xFFFF)
        data.append(contentsOf: withUnsafeBytes(of: transactionID.bigEndian) { Array($0) })
        data.append(contentsOf: withUnsafeBytes(of: UInt16(0x0100).bigEndian) { Array($0) }) // Flags: standard query, recursion desired
        data.append(contentsOf: withUnsafeBytes(of: UInt16(1).bigEndian) { Array($0) })    // Questions: 1
        data.append(contentsOf: withUnsafeBytes(of: UInt16(0).bigEndian) { Array($0) })      // Answers: 0
        data.append(contentsOf: withUnsafeBytes(of: UInt16(0).bigEndian) { Array($0) })      // Authority: 0
        data.append(contentsOf: withUnsafeBytes(of: UInt16(0).bigEndian) { Array($0) })      // Additional: 0

        // Question section: domain name
        let labels = domain.split(separator: ".")
        for label in labels {
            let length = UInt8(label.count)
            data.append(length)
            data.append(contentsOf: label.utf8)
        }
        data.append(0) // Root label

        // Question section: query type
        let queryTypeValue: UInt16
        switch queryType {
        case .A: queryTypeValue = 1
        case .AAAA: queryTypeValue = 28
        case .CNAME: queryTypeValue = 5
        case .MX: queryTypeValue = 15
        case .TXT: queryTypeValue = 16
        case .NS: queryTypeValue = 2
        }
        data.append(contentsOf: withUnsafeBytes(of: queryTypeValue.bigEndian) { Array($0) })

        // Question section: query class (IN = 1)
        data.append(contentsOf: withUnsafeBytes(of: UInt16(1).bigEndian) { Array($0) })

        return data
    }

    // MARK: - Cache Management

    private func cacheResult(key: String, result: DNSResult, ttl: UInt32) {
        // Evict expired entries
        evictExpiredCache()

        // Evict oldest if at capacity
        if cache.count >= maxCacheSize {
            if let oldestKey = cache.keys.first {
                cache.removeValue(forKey: oldestKey)
            }
        }

        let expiresAt = Date().addingTimeInterval(Double(ttl))
        cache[key] = CachedDNSResult(
            result: result,
            expiresAt: expiresAt,
            createdAt: Date()
        )
    }

    private func evictExpiredCache() {
        let now = Date()
        for (key, cached) in cache where cached.isExpired {
            cache.removeValue(forKey: key)
        }
    }
}
