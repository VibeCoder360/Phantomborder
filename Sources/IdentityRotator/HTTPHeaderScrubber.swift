// HTTPHeaderScrubber.swift — Strips and rewrites HTTP headers to prevent fingerprinting
// Removes X-Forwarded-For, Via, User-Agent fingerprints, and other identifying headers

import Foundation
import CoreProxy

/// Errors during header scrubbing
public enum HeaderScrubError: Error, Sendable, LocalizedError {
    case invalidHeaderName
    case customValueGenerationFailed

    public var errorDescription: String? {
        switch self {
        case .invalidHeaderName:
            return "Invalid HTTP header name"
        case .customValueGenerationFailed:
            return "Failed to generate custom header value"
        }
    }
}

/// Manages HTTP header scrubbing and randomization
public actor HTTPHeaderScrubber: Sendable {
    // MARK: - State

    /// Rules for scrubbing headers
    private var scrubRules: [HeaderScrubRule]

    /// Whether scrubbing is enabled
    public private(set) var isEnabled: Bool

    /// Custom User-Agent pool for rotation
    private var userAgentPool: [String]

    /// Current User-Agent index
    private var currentUserAgentIndex: Int = 0

    /// Custom Accept-Language pool
    private var acceptLanguagePool: [String]

    /// Current Accept-Language index
    private var currentLanguageIndex: Int = 0

    /// Custom replacement values (for .replace action)
    private var replacementValues: [String: String]

    /// Scrub statistics
    private var scrubStats: ScrubStats

    // MARK: - Types

    public struct ScrubStats: Sendable, Codable {
        public var totalHeadersScrubbed: Int = 0
        public var userAgentsRotated: Int = 0
        public var customValuesGenerated: Int = 0

        public init() {}
    }

    // MARK: - Init

    public init(
        isEnabled: Bool = true,
        customRules: [HeaderScrubRule] = [],
        userAgentPool: [String]? = nil,
        acceptLanguagePool: [String]? = nil,
        replacementValues: [String: String]? = nil
    ) {
        self.isEnabled = isEnabled
        self.scrubRules = defaultHeaderScrubRules + customRules
        self.userAgentPool = userAgentPool ?? Self.defaultUserAgentPool()
        self.acceptLanguagePool = acceptLanguagePool ?? Self.defaultAcceptLanguagePool()
        self.replacementValues = replacementValues ?? Self.defaultReplacements()
        self.scrubStats = ScrubStats()

        // Randomize starting positions
        self.currentUserAgentIndex = Int.random(in: 0..<max(self.userAgentPool.count, 1))
        self.currentLanguageIndex = Int.random(in: 0..<max(self.acceptLanguagePool.count, 1))
    }

    // MARK: - Configuration

    /// Enable or disable header scrubbing
    public func setEnabled(_ enabled: Bool) {
        isEnabled = enabled
    }

    /// Add custom scrub rules
    public func addRules(_ rules: [HeaderScrubRule]) {
        scrubRules.append(contentsOf: rules)
    }

    /// Remove a scrub rule by header name
    public func removeRule(headerName: String) {
        scrubRules.removeAll { $0.headerName.lowercased() == headerName.lowercased() }
    }

    /// Update User-Agent pool
    public func updateUserAgentPool(_ pool: [String]) {
        self.userAgentPool = pool
        currentUserAgentIndex = Int.random(in: 0..<max(pool.count, 1))
    }

    /// Update Accept-Language pool
    public func updateAcceptLanguagePool(_ pool: [String]) {
        self.acceptLanguagePool = pool
        currentLanguageIndex = Int.random(in: 0..<max(pool.count, 1))
    }

    /// Set a custom replacement value for a header
    public func setReplacement(header: String, value: String) {
        replacementValues[header.lowercased()] = value
    }

    // MARK: - Header Processing

    /// Process HTTP headers: apply all scrub rules
    /// Returns the modified headers dictionary
    public func scrubHeaders(_ headers: [String: String]) -> [String: String] {
        guard isEnabled else { return headers }

        var result = headers

        for rule in scrubRules {
            // Case-insensitive header matching
            let matchingKey = result.keys.first {
                $0.lowercased() == rule.headerName.lowercased()
            }

            guard let key = matchingKey else { continue }

            switch rule.action {
            case .strip:
                result.removeValue(forKey: key)
                scrubStats.totalHeadersScrubbed += 1

            case .replace:
                if let replacement = getReplacementValue(for: rule.headerName) {
                    result[key] = replacement
                    scrubStats.totalHeadersScrubbed += 1
                }

            case .randomize:
                if let randomized = generateRandomValue(for: rule.headerName) {
                    result[key] = randomized
                    scrubStats.totalHeadersScrubbed += 1
                    scrubStats.customValuesGenerated += 1
                }
            }
        }

        return result
    }

    /// Process raw HTTP headers as bytes (for TCP proxy interception)
    /// Returns modified header bytes
    public func scrubRawHeaders(_ data: Data) -> Data {
        guard isEnabled else { return data }

        // Parse HTTP headers from bytes
        guard let headerString = String(data: data, encoding: .utf8) else { return data }

        // Split into lines
        var lines = headerString.components(separatedBy: "\r\n")
        var modifiedLines: [String] = []

        for line in lines {
            // Check if this line is a header (contains colon)
            guard let colonIndex = line.firstIndex(of: ":") else {
                modifiedLines.append(line)
                continue
            }

            let headerName = String(line[..<colonIndex]).trimmingCharacters(in: .whitespaces)

            // Find matching rule
            let matchingRule = scrubRules.first {
                $0.headerName.lowercased() == headerName.lowercased()
            }

            guard let rule = matchingRule else {
                modifiedLines.append(line)
                continue
            }

            switch rule.action {
            case .strip:
                scrubStats.totalHeadersScrubbed += 1
                // Don't add this line

            case .replace:
                if let replacement = getReplacementValue(for: rule.headerName) {
                    modifiedLines.append("\(headerName): \(replacement)")
                    scrubStats.totalHeadersScrubbed += 1
                }

            case .randomize:
                if let randomized = generateRandomValue(for: rule.headerName) {
                    modifiedLines.append("\(headerName): \(randomized)")
                    scrubStats.totalHeadersScrubbed += 1
                    scrubStats.customValuesGenerated += 1
                }
            }
        }

        let result = modifiedLines.joined(separator: "\r\n")
        return Data(result.utf8)
    }

    /// Get the current User-Agent string
    public func getCurrentUserAgent() -> String? {
        guard !userAgentPool.isEmpty else { return nil }
        return userAgentPool[currentUserAgentIndex % userAgentPool.count]
    }

    /// Rotate to the next User-Agent
    @discardableResult
    public func rotateUserAgent() -> String? {
        guard !userAgentPool.isEmpty else { return nil }
        currentUserAgentIndex = (currentUserAgentIndex + 1) % userAgentPool.count
        scrubStats.userAgentsRotated += 1
        return getCurrentUserAgent()
    }

    /// Get the current Accept-Language string
    public func getCurrentAcceptLanguage() -> String? {
        guard !acceptLanguagePool.isEmpty else { return nil }
        return acceptLanguagePool[currentLanguageIndex % acceptLanguagePool.count]
    }

    /// Get scrub statistics
    public func getStats() -> ScrubStats {
        return scrubStats
    }

    /// Reset statistics
    public func resetStats() {
        scrubStats = ScrubStats()
    }

    // MARK: - Internal

    private func getReplacementValue(for header: String) -> String? {
        let key = header.lowercased()

        if let custom = replacementValues[key] {
            return custom
        }

        // Built-in replacements
        switch key {
        case "user-agent":
            return getCurrentUserAgent()
        case "accept-language":
            return getCurrentAcceptLanguage()
        default:
            return replacementValues[key]
        }
    }

    private func generateRandomValue(for header: String) -> String? {
        let key = header.lowercased()

        switch key {
        case "user-agent":
            // Pick a random UA from pool
            if !userAgentPool.isEmpty {
                let index = Int.random(in: 0..<userAgentPool.count)
                scrubStats.userAgentsRotated += 1
                return userAgentPool[index]
            }

        case "accept-language":
            if !acceptLanguagePool.isEmpty {
                let index = Int.random(in: 0..<acceptLanguagePool.count)
                return acceptLanguagePool[index]
            }

        case "accept-encoding":
            // Randomly shuffle encoding preferences
            let encodings = ["gzip", "deflate", "br", "zstd"]
            let shuffled = encodings.shuffled()
            return shuffled.joined(separator: ", ")

        case "dnt":
            return Bool.random() ? "1" : "0"

        case "sec-ch-ua":
            // Generate a random sec-ch-ua header value
            let brands = [
                '"Chromium";v="120", "Google Chrome";v="120", "Not-A.Brand";v="99"',
                '"Chromium";v="119", "Google Chrome";v="119", "Not-A.Brand";v="24"',
                '"Chromium";v="121", "Google Chrome";v="121", "Not-A.Brand";v="99"',
                '"Firefox";v="121"',
                '"Safari";v="17.2"',
                '"Not_A Brand";v="8", "Chromium";v="120", "Microsoft Edge";v="120"',
            ]
            return brands.randomElement()

        default:
            break
        }

        return nil
    }

    // MARK: - Default Pools

    /// Default User-Agent pool with common browser strings
    public static func defaultUserAgentPool() -> [String] {
        return [
            // Chrome on macOS
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
            // Firefox on macOS
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:120.0) Gecko/20100101 Firefox/120.0",
            // Safari on macOS
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
            // Chrome on Windows
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
            // Edge on Windows
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
            // Chrome on Linux
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            // iOS Safari
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
            // Android Chrome
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
        ]
    }

    /// Default Accept-Language pool
    public static func defaultAcceptLanguagePool() -> [String] {
        return [
            "en-US,en;q=0.9",
            "en-GB,en;q=0.9",
            "en-US,en;q=0.9,fr;q=0.8",
            "en-US,en;q=0.9,de;q=0.8",
            "en-US,en;q=0.9,es;q=0.8",
            "en-US,en;q=0.9,ja;q=0.8",
            "en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7",
            "en-GB,en-US;q=0.9,en;q=0.8",
            "de-DE,de;q=0.9,en;q=0.8",
            "fr-FR,fr;q=0.9,en;q=0.8",
            "ja-JP,ja;q=0.9,en;q=0.8",
            "zh-CN,zh;q=0.9,en;q=0.8",
            "es-ES,es;q=0.9,en;q=0.8",
            "pt-BR,pt;q=0.9,en;q=0.8",
            "ko-KR,ko;q=0.9,en;q=0.8",
        ]
    }

    /// Default replacement values
    public static func defaultReplacements() -> [String: String] {
        return [
            "user-agent": defaultUserAgentPool().randomElement()!,
            "accept-language": defaultAcceptLanguagePool().randomElement()!,
        ]
    }
}
