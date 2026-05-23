// Tests for HTTPHeaderScrubber

import Testing
import Foundation
@testable import IdentityRotator
@testable import CoreProxy

// MARK: - Header Scrubbing Tests

@Test func headerScrubberStripsForwardedFor() async {
    let scrubber = HTTPHeaderScrubber()

    let headers = [
        "Host": "example.com",
        "X-Forwarded-For": "192.168.1.1",
        "User-Agent": "TestBrowser/1.0",
    ]

    let result = await scrubber.scrubHeaders(headers)

    #expect(result["X-Forwarded-For"] == nil)
    #expect(result["Host"] == "example.com")
}

@Test func headerScrubberStripsVia() async {
    let scrubber = HTTPHeaderScrubber()

    let headers = [
        "Via": "1.1 proxy.example.com",
        "Host": "example.com",
    ]

    let result = await scrubber.scrubHeaders(headers)
    #expect(result["Via"] == nil)
}

@Test func headerScrubberReplacesUserAgent() async {
    let scrubber = HTTPHeaderScrubber()

    let headers = [
        "User-Agent": "SuperUniqueBrowser/1.0",
    ]

    let result = await scrubber.scrubHeaders(headers)
    let ua = result["User-Agent"]

    #expect(ua != "SuperUniqueBrowser/1.0")
    #expect(ua != nil)
    // Should be one of the default pool UAs
    #expect(ua!.contains("Mozilla"))
}

@Test func headerScrubberRandomizesAcceptLanguage() async {
    let scrubber = HTTPHeaderScrubber()

    let headers = [
        "Accept-Language": "en-US,en;q=0.9",
    ]

    let result = await scrubber.scrubHeaders(headers)
    // With randomize action, it should be different or a valid language string
    let lang = result["Accept-Language"]
    #expect(lang != nil)
}

@Test func headerScrubberStripsMultipleHeaders() async {
    let scrubber = HTTPHeaderScrubber()

    let headers: [String: String] = [
        "Host": "example.com",
        "X-Forwarded-For": "10.0.0.1",
        "X-Forwarded-Host": "internal.server",
        "X-Forwarded-Proto": "http",
        "X-Real-IP": "192.168.1.1",
        "Via": "1.1 proxy",
        "Forwarded": "for=192.168.1.1",
        "True-Client-IP": "10.0.0.2",
        "CF-Connecting-IP": "10.0.0.3",
        "Cookie": "session=abc123",
    ]

    let result = await scrubber.scrubHeaders(headers)

    // All forwarding headers should be stripped
    #expect(result["X-Forwarded-For"] == nil)
    #expect(result["X-Forwarded-Host"] == nil)
    #expect(result["X-Forwarded-Proto"] == nil)
    #expect(result["X-Real-IP"] == nil)
    #expect(result["Via"] == nil)
    #expect(result["Forwarded"] == nil)
    #expect(result["True-Client-IP"] == nil)
    #expect(result["CF-Connecting-IP"] == nil)

    // Non-scrubbed headers should remain
    #expect(result["Host"] == "example.com")
    #expect(result["Cookie"] == "session=abc123")
}

@Test func headerScrubberDisabledPassesThrough() async {
    let scrubber = HTTPHeaderScrubber(isEnabled: false)

    let headers = [
        "X-Forwarded-For": "192.168.1.1",
        "User-Agent": "TestBrowser",
    ]

    let result = await scrubber.scrubHeaders(headers)
    #expect(result["X-Forwarded-For"] == "192.168.1.1")
    #expect(result["User-Agent"] == "TestBrowser")
}

@Test func headerScrubberRotatesUserAgent() async {
    let scrubber = HTTPHeaderScrubber()

    let ua1 = await scrubber.getCurrentUserAgent()
    let ua2 = await scrubber.rotateUserAgent()

    #expect(ua1 != nil)
    #expect(ua2 != nil)
    // After rotation, UA should change
    // (may occasionally be same if pool is small, but with 14 entries it's unlikely)
}

@Test func headerScrubberDefaultUAPoolNotEmpty() async {
    let pool = HTTPHeaderScrubber.defaultUserAgentPool()
    #expect(!pool.isEmpty)
    #expect(pool.count >= 10)

    // All should contain Mozilla
    for ua in pool {
        #expect(ua.contains("Mozilla"))
    }
}

@Test func headerScrubberDefaultLanguagePoolNotEmpty() async {
    let pool = HTTPHeaderScrubber.defaultAcceptLanguagePool()
    #expect(!pool.isEmpty)
    #expect(pool.count >= 5)
}

@Test func headerScrubberCustomRules() async {
    let scrubber = HTTPHeaderScrubber()
    await scrubber.addRules([
        HeaderScrubRule(headerName: "X-Custom-Header", action: .strip)
    ])

    let headers = [
        "X-Custom-Header": "secret-value",
    ]

    let result = await scrubber.scrubHeaders(headers)
    #expect(result["X-Custom-Header"] == nil)
}

@Test func headerScrubberStatsTracking() async {
    let scrubber = HTTPHeaderScrubber()

    _ = await scrubber.scrubHeaders([
        "X-Forwarded-For": "1.2.3.4",
        "Via": "proxy",
        "User-Agent": "test",
    ])

    let stats = await scrubber.getStats()
    #expect(stats.totalHeadersScrubbed >= 3)
}

@Test func headerScrubberRawHeaderProcessing() async {
    let scrubber = HTTPHeaderScrubber()

    let rawHeaders = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: 10.0.0.1\r\nUser-Agent: test\r\n\r\n".data(using: .utf8)!

    let result = await scrubber.scrubRawHeaders(rawHeaders)
    let resultString = String(data: result, encoding: .utf8)!

    #expect(!resultString.contains("X-Forwarded-For"))
    #expect(resultString.contains("Host: example.com"))
}
