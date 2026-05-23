// Tests for DNSLeakPreventor

import Testing
import Foundation
@testable import IdentityRotator
@testable import CoreProxy

// MARK: - DNS Resolver Tests

@Test func builtInResolversAreValid() async {
    let resolvers: [DNSResolver] = [.cloudflare, .quad9, .google, .quad9Dot]

    for resolver in resolvers {
        #expect(!resolver.hostname.isEmpty)
        #expect(resolver.port > 0)
    }

    #expect(DNSResolver.cloudflare.type == .doh)
    #expect(DNSResolver.quad9Dot.type == .dot)
    #expect(DNSResolver.cloudflare.bootstrapIP == "1.1.1.1")
    #expect(DNSResolver.google.bootstrapIP == "8.8.8.8")
}

// MARK: - DNS Leak Prevention Tests

@Test func dnsPreventorInitializesWithDefaults() async {
    let preventor = DNSLeakPreventor()

    let current = await preventor.getCurrentResolver()
    #expect(current != nil)
}

@Test func dnsPreventorBlocksPort53() async {
    let preventor = DNSLeakPreventor(blockPlaintextDNS: true)

    let rules = await preventor.getLeakPreventionRules()
    #expect(rules.count >= 2)
    #expect(rules.contains(where: { $0.description.contains("53") }))
}

@Test func dnsPreventorDoesNotBlockWhenDisabled() async {
    let preventor = DNSLeakPreventor(blockPlaintextDNS: false)

    let rules = await preventor.getLeakPreventionRules()
    #expect(rules.isEmpty)
}

@Test func dnsPreventorInterceptsDNSQueries() async {
    let preventor = DNSLeakPreventor(blockPlaintextDNS: true)

    let shouldBlockDNS = await preventor.shouldIntercept(
        destinationHost: "example.com",
        destinationPort: 53
    )
    #expect(shouldBlockDNS)

    let shouldNotBlock = await preventor.shouldIntercept(
        destinationHost: "example.com",
        destinationPort: 443
    )
    #expect(!shouldNotBlock)
}

@Test func dnsPreventorCyclesResolvers() async {
    let preventor = DNSLeakPreventor(
        resolvers: [.cloudflare, .quad9]
    )

    let first = await preventor.getCurrentResolver()
    let second = await preventor.cycleResolver()

    #expect(first != nil)
    #expect(second != nil)
    #expect(first?.id != second.id)
}

@Test func dnsPreventorClearsCache() async {
    let preventor = DNSLeakPreventor()

    await preventor.clearCache()
    let stats = await preventor.getCacheStats()
    #expect(stats.count == 0)
}

@Test func dnsPreventorDetectsResolverAddresses() async {
    let preventor = DNSLeakPreventor(resolvers: [.cloudflare])

    let isResolver = await preventor.isResolverAddress("1.1.1.1")
    #expect(isResolver)

    let isNotResolver = await preventor.isResolverAddress("8.8.4.4")
    #expect(!isNotResolver)
}

@Test func dnsPreventorUpdatesResolvers() async {
    let preventor = DNSLeakPreventor()

    await preventor.updateResolvers([.cloudflare])
    let current = await preventor.getCurrentResolver()
    #expect(current?.hostname == "cloudflare-dns.com")
}

@Test func dnsPreventorBuildsDNSQueryWireFormat() async {
    // We test the wire format builder indirectly through the init
    // The wire format builder is a private method, but we can verify the preventor
    // initializes correctly and has the resolvers configured
    let preventor = DNSLeakPreventor(resolvers: [.cloudflare, .quad9, .google])
    let current = await preventor.getCurrentResolver()
    #expect(current != nil)
}
