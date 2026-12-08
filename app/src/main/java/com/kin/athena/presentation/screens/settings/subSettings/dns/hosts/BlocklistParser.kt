/* Copyright (C) 2025-2026 Vexzure
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package com.kin.athena.presentation.screens.settings.subSettings.dns.hosts

/**
 * Represents a parsed blocklist rule with its type and pattern
 */
sealed class BlocklistRule {
    data class PlainDomain(val domain: String) : BlocklistRule()
    /**
     * The domain and all of its subdomains, as ABP "||x^", dnsmasq "address=/x/" and "*.x" mean it.
     * [important] ("$important") wins over the allow rules of the lists, but not over the user's own allows.
     */
    data class SuffixDomain(val domain: String, val important: Boolean = false) : BlocklistRule()
    /** "*" stands for any run of characters. Matched by [DomainPatterns] without a Regex. */
    data class WildcardDomain(val pattern: String) : BlocklistRule()
    /** Not compiled here: [DomainPatterns] compiles only the patterns that need a real Regex */
    data class RegexPattern(val pattern: String) : BlocklistRule()
    /** ABP "@@||x^": the domain and its subdomains. [important] ("$important") also wins over "$important" blocks. */
    data class WhitelistDomain(val domain: String, val important: Boolean = false) : BlocklistRule()
    /** ABP "$badfilter": turns off [rule], the same ABP rule without "$badfilter", in every list */
    data class BadFilter(val rule: BlocklistRule) : BlocklistRule()
}

/**
 * Parser for multiple blocklist formats:
 * - Hosts file format (127.0.0.1 example.com, 0.0.0.0 example.com)
 * - ABP format (||example.com^, @@||example.com^)
 * - DNSmasq format (address=/example.com/, local=/example.com/, server=/example.com/)
 * - Wildcard domains (*.example.com, ads*.example.com)
 * - Regex patterns (/pattern/)
 */
object BlocklistParser {
    private const val IPV4_LOOPBACK = "127.0.0.1"
    private const val IPV6_LOOPBACK = "::1"
    private const val NO_ROUTE = "0.0.0.0"
    private const val REGEX_CHARS = "^$[]()\\+?|"
    // The character after '#' in the element hiding rules of browser lists: "##", "#@#", "#?#", "#$#", "#%#"
    private const val COSMETIC_MARKERS = "#@?$%"
    // AdGuard Home matches a DNS query as a page load, so a rule that only leaves out other request types still applies
    private val NEGATED_REQUEST_TYPES = setOf(
        "~script", "~stylesheet", "~subdocument", "~object", "~image", "~xmlhttprequest",
        "~media", "~font", "~websocket", "~ping", "~other",
    )

    /**
     * Parse a single line from a blocklist file
     * Returns a BlocklistRule if the line is valid, null otherwise
     */
    fun parseLine(line: String): BlocklistRule? {
        if (line.isEmpty()) {
            return null
        }

        // Fast path: check first char to skip common cases
        val firstChar = line[0]
        if (firstChar == '#' || firstChar == '!' || firstChar == ' ' || firstChar == '\t') {
            return null
        }

        val trimmedLine = line.trim()
        if (trimmedLine.isEmpty() || isCosmeticRule(trimmedLine)) {
            return null
        }

        // Fast path: detect format by first character for efficiency
        return when (firstChar) {
            '|' -> parseABPFormat(trimmedLine)
            '@' -> parseABPFormat(trimmedLine)
            'a', 'l', 's' -> if (isDNSmasqLine(trimmedLine)) parseDNSmasqFormat(trimmedLine) else parseDomainFormat(trimmedLine)
            '/' -> parseRegexFormat(trimmedLine)
            '0', '1', '2', ':', '*' -> parseHostsFormat(trimmedLine)
            else -> parseDomainFormat(trimmedLine)
        }
    }

    // Plain domains, wildcards and Pi-hole regexes
    private fun parseDomainFormat(line: String): BlocklistRule? =
        if (line.any { it in REGEX_CHARS }) {
            parsePiholeRegexFormat(line)
        } else if (line.contains('*')) {
            parseWildcardFormat(line)
        } else {
            parseHostsFormat(line)
        }

    /**
     * Browser lists such as EasyList have element hiding rules like "example.com##.ad" and "example.com#@#.ad". They hide
     * parts of a page and never block a name, but cut at '#' as a comment they would block the whole site (and
     * "www.google.*##.ad" every Google search domain). A hosts line has whitespace before its comment, these rules none.
     */
    private fun isCosmeticRule(line: String): Boolean {
        for (i in 0 until line.length - 1) {
            val c = line[i]
            if (c == ' ' || c == '\t') return false
            if (c == '#' && line[i + 1] in COSMETIC_MARKERS) return true
        }
        return false
    }

    /**
     * Parse ABP (Adblock Plus) format
     * Examples:
     * - ||example.com^ (block domain and its subdomains)
     * - @@||example.com^ (whitelist domain and its subdomains)
     * - ||ads.example.com^ (block subdomain)
     * - ||example.com^$important (block even where an allow rule of a list allows it)
     * - ||example.com^$badfilter (turn off "||example.com^" in every list)
     *
     * Browser lists such as EasyList tie most rules to a page, a request type or a path, as in
     * "@@||example.com^$script,domain=site.com" or "@@||cdn.example.com^ads.js". As DNS rules they would allow or
     * block the whole domain, so like AdGuard Home only rules about the whole host are kept.
     */
    private fun parseABPFormat(line: String): BlocklistRule? {
        val modifiers = line.indexOf('$')
        if (modifiers != -1) {
            return withModifiers(parseABPFormat(line.substring(0, modifiers)) ?: return null, line, modifiers + 1)
        }
        // Anything after "^" but a closing "|", such as "^ads.js" or "^?id=", is about some addresses on the host
        val separator = line.indexOf('^')
        if (separator != -1 && separator != line.length - 1 && !(separator == line.length - 2 && line.endsWith('|'))) {
            return null
        }

        // Whitelist rules start with @@
        if (line.startsWith("@@||") && line.contains("^")) {
            val domain = line.substring(4, line.indexOf("^"))
                .lowercase()
                .trim()
                // "@@||*.x^" allows x and its subdomains, as "||*.x^" blocks them
                .removePrefix("*.")

            if (domain.isNotEmpty() && isValidDomain(domain)) {
                return BlocklistRule.WhitelistDomain(domain)
            }
        }

        // Block rules start with ||
        if (line.startsWith("||") && line.contains("^")) {
            val domain = line.substring(2, line.indexOf("^"))
                .lowercase()
                .trim()

            // "||*.x^" blocks x and its subdomains, as "*.x" does
            if (domain.startsWith("*.")) return parseWildcardDomain(domain)
            if (domain.isNotEmpty() && isValidDomain(domain)) {
                // Check if it contains wildcards
                if (domain.contains("*")) {
                    return BlocklistRule.WildcardDomain(domain)
                }
                return BlocklistRule.SuffixDomain(domain)
            }
        }

        return null
    }

    private fun isDNSmasqLine(line: String) =
        line.startsWith("address=/") || line.startsWith("local=/") || line.startsWith("server=/")

    /**
     * [rule] with the ABP modifiers that follow [start] in [line], or null when one of them makes the rule about
     * something else than a DNS query for the host. Like AdGuard Home, "$important", "$badfilter" and negated request
     * types are kept. "$all" blocks every request to the host, which for DNS is the plain rule. Every other
     * modifier ("$third-party", "$domain=", "$script", "$popup", "$document", "$denyallow=", "$dnstype=", "$client=",
     * ...) skips the rule.
     */
    private fun withModifiers(rule: BlocklistRule, line: String, start: Int): BlocklistRule? {
        var important = false
        var badFilter = false
        for (modifier in line.substring(start).lowercase().split(',')) {
            when (modifier.trim()) {
                "important" -> important = true
                "badfilter" -> badFilter = true
                "all" -> {}
                in NEGATED_REQUEST_TYPES -> {}
                else -> return null
            }
        }
        val result = when (rule) {
            is BlocklistRule.SuffixDomain -> rule.copy(important = important)
            is BlocklistRule.WhitelistDomain -> rule.copy(important = important)
            // Patterns have no "$important" tier and can't be turned off
            else -> if (badFilter) return null else rule
        }
        return if (badFilter) BlocklistRule.BadFilter(result) else result
    }

    /**
     * Parse DNSmasq format, which blocks the domain and its subdomains
     * Examples:
     * - address=/example.com/
     * - address=/ads.example.com/0.0.0.0
     * - address=/ads.example.com/127.0.0.1
     * - address=/ads.example.com/::
     * - local=/ads.example.com/ and server=/ads.example.com/ (answered locally, so blocked)
     * server=/example.com/1.2.3.4 sends the domain to another server and blocks nothing.
     */
    private fun parseDNSmasqFormat(line: String): BlocklistRule? {
        val start = line.indexOf('/') + 1
        if (!line.startsWith("address=/") && line.lastIndexOf('/') != line.length - 1) {
            return null
        }

        // Split the rest after the first "/"
        val parts = line.substring(start).split("/", limit = 2)
        if (parts.isEmpty()) {
            return null
        }

        val domain = parts[0].lowercase().trim()

        if (domain.isEmpty()) {
            return null
        }

        val isValid = isValidDomainOrPattern(domain)
        if (!isValid) {
            return null
        }

        // Check if it contains wildcards
        if (domain.contains('*')) {
            return BlocklistRule.WildcardDomain(domain)
        }
        return BlocklistRule.SuffixDomain(domain)
    }

    /**
     * Parse regex format
     * Examples:
     * - /ad[s]?\..*\.com/
     * - /^ads?\./
     */
    private fun parseRegexFormat(line: String): BlocklistRule? {
        if (!line.startsWith("/") || !line.endsWith("/")) {
            return null
        }

        val pattern = line.substring(1, line.length - 1)

        if (pattern.isEmpty()) {
            return null
        }

        // Browser rules such as "/ads/banner/" can never match a host name
        return if (HostRegex.canMatchHostName(pattern)) BlocklistRule.RegexPattern(pattern) else null
    }

    /**
     * Parse Pi-hole style regex format (raw regex without delimiters)
     * Examples:
     * - ^ad[s]?[0-9]*\.
     * - (^|\.)ad[s]?\d*\.
     * This must come after other formats to avoid false positives
     */
    private fun parsePiholeRegexFormat(line: String): BlocklistRule? {
        // Fast check: if already validated to have regex chars, skip re-check
        val commentIndex = line.indexOf('#')
        val cleanLine = if (commentIndex != -1) {
            line.substring(0, commentIndex).trim()
        } else {
            line.trim()
        }

        if (cleanLine.isEmpty()) {
            return null
        }

        // Browser rules such as "-ad-banner.$image" can never match a host name
        return if (HostRegex.canMatchHostName(cleanLine)) BlocklistRule.RegexPattern(cleanLine) else null
    }

    /**
     * Parse wildcard format
     * Examples:
     * - *.doubleclick.net
     * - ads.*.com
     * - *.ads.*
     */
    private fun parseWildcardFormat(line: String): BlocklistRule? {
        val commentIndex = line.indexOf('#')
        val cleanLine = if (commentIndex != -1) {
            line.substring(0, commentIndex).trim().lowercase()
        } else {
            line.trim().lowercase()
        }

        if (cleanLine.isEmpty() || !cleanLine.contains('*')) {
            return null
        }

        if (!isValidDomainWithWildcard(cleanLine)) {
            return null
        }

        return BlocklistRule.WildcardDomain(cleanLine)
    }

    /**
     * Parse traditional hosts file format
     * Examples:
     * - 127.0.0.1 example.com
     * - 0.0.0.0 ads.example.com
     * - ::1 tracker.example.com
     * - example.com (plain domain)
     */
    private fun parseHostsFormat(line: String): BlocklistRule? {
        val commentIndex = line.indexOf('#')
        var cleanLine = if (commentIndex != -1) {
            line.substring(0, commentIndex).trim().lowercase()
        } else {
            line.trim().lowercase()
        }

        if (cleanLine.isEmpty()) {
            return null
        }

        var startOfHost = 0

        // Fast path: check first chars for IP addresses
        if (cleanLine.startsWith("127.0.0.1")) {
            startOfHost = 9 // length of "127.0.0.1"
        } else if (cleanLine.startsWith("0.0.0.0")) {
            startOfHost = 7 // length of "0.0.0.0"
        } else if (cleanLine.startsWith("::1")) {
            startOfHost = 3 // length of "::1"
        }

        if (startOfHost >= cleanLine.length) {
            return null
        }

        // Extract the domain (take first token after IP or entire line)
        val domain = firstToken(if (startOfHost > 0) cleanLine.substring(startOfHost).trim() else cleanLine)

        if (domain.isEmpty()) {
            return null
        }

        if (domain.indexOf('*') != -1) {
            return parseWildcardDomain(domain)
        }

        // Validate as a domain - be lenient to accept plain domain lists
        if (!isValidDomainOrPattern(domain)) {
            return null
        }

        return BlocklistRule.PlainDomain(domain)
    }

    /**
     * "*.x" blocks x and its subdomains like "||x^", as Blocky reads it. HaGeZi's wildcard lists are made for that: they
     * list the same names as their "||x^" lists. A "*" anywhere else, or before one label as in "*.zip", stays a wildcard.
     */
    private fun parseWildcardDomain(domain: String): BlocklistRule? {
        if (domain.startsWith("*.") && domain.indexOf('*', 2) == -1) {
            val suffix = domain.substring(2)
            if (isValidDomainOrPattern(suffix)) {
                return BlocklistRule.SuffixDomain(suffix)
            }
        }
        return if (isValidDomainWithWildcard(domain)) BlocklistRule.WildcardDomain(domain) else null
    }

    /**
     * The text before the first whitespace, as split(Regex("\\s+"))[0] gave it on Android, where ICU's \s is
     * tab, line feed, form feed, carriage return and the Unicode space separators. No Regex per line.
     */
    private fun firstToken(text: String): String {
        for (i in text.indices) {
            val c = text[i]
            if (c == '\t' || c == '\n' || c == '\u000C' || c == '\r' || Character.isSpaceChar(c)) {
                return text.substring(0, i)
            }
        }
        return text
    }

    /**
     * Check if a domain is valid (allows wildcards)
     */
    private fun isValidDomainWithWildcard(domain: String): Boolean {
        if (domain.isEmpty()) return false

        // Remove wildcards for validation
        val withoutWildcards = domain.replace("*", "a")
        return isValidDomain(withoutWildcards)
    }

    /**
     * Check if a domain is valid (strict validation for specific formats)
     */
    private fun isValidDomain(domain: String): Boolean {
        if (domain.isEmpty() || domain.length > 253) {
            return false
        }

        // Must contain at least one dot or be localhost
        if (!domain.contains(".") && domain != "localhost") {
            return false
        }

        // Check each label - be more lenient, allow consecutive hyphens. Walked in place: no list or string per label.
        var start = 0
        while (true) {
            var end = domain.indexOf('.', start)
            if (end == -1) end = domain.length
            val length = end - start
            if (length == 0 || length > 63) {
                return false
            }

            // Labels can only contain alphanumeric, hyphens, and underscores, so whitespace is invalid too
            for (i in start until end) {
                val c = domain[i]
                if (!(c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '_' || c == '-')) {
                    return false
                }
            }

            // Cannot start or end with hyphen (but allow consecutive hyphens in middle)
            if (domain[start] == '-' || domain[end - 1] == '-') {
                return false
            }
            if (end == domain.length) return true
            start = end + 1
        }
    }

    /**
     * Check if a domain or pattern is valid (more lenient for plain domain lists)
     * This allows domains without strict validation for blocklists that may have
     * unusual but valid domain patterns
     */
    private fun isValidDomainOrPattern(domain: String): Boolean {
        val len = domain.length
        if (len == 0 || len > 253) {
            return false
        }

        // Fast check for dots
        val hasDot = domain.indexOf('.') != -1
        if (!hasDot && domain != "localhost") {
            return false
        }

        // Cannot start or end with dot
        val firstChar = domain[0]
        val lastChar = domain[len - 1]
        if (firstChar == '.' || lastChar == '.') {
            return false
        }

        // Fast validation: check for invalid chars
        for (i in 0 until len) {
            val c = domain[i]
            val isValid = (c in 'a'..'z') || (c in 'A'..'Z') || (c in '0'..'9') ||
                          c == '.' || c == '-' || c == '_'
            if (!isValid) {
                return false
            }
            // Check for consecutive dots
            if (c == '.' && i > 0 && domain[i - 1] == '.') {
                return false
            }
        }

        return true
    }
}
