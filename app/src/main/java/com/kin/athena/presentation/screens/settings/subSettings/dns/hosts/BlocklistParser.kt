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
 * - Hosts file format (127.0.0.1 example.com, 0.0.0.0 example.com, 0.0.0.0 a.example.com b.example.com)
 * - ABP format (||example.com^, @@||example.com^)
 * - DNSmasq format (address=/example.com/, local=/example.com/, server=/example.com/, address=/a.com/b.com/0.0.0.0)
 * - Wildcard domains (*.example.com, ads*.example.com)
 * - Regex patterns (/pattern/)
 */
object BlocklistParser {
    private const val IPV4_LOOPBACK = "127.0.0.1"
    private const val IPV6_LOOPBACK = "::1"
    private const val NO_ROUTE = "0.0.0.0"
    private const val IPV6_NO_ROUTE = "::"
    private const val REGEX_CHARS = "^$[]()\\+?|"
    // The character after '#' in the element hiding rules of browser lists: "##", "#@#", "#?#", "#$#", "#%#"
    private const val COSMETIC_MARKERS = "#@?$%"
    // AdGuard Home matches a DNS query as a page load, so a rule that only leaves out other request types still applies
    private val NEGATED_REQUEST_TYPES = setOf(
        "~script", "~stylesheet", "~subdocument", "~object", "~image", "~xmlhttprequest",
        "~media", "~font", "~websocket", "~ping", "~other",
    )

    /** Hosts-format lists list these too. They name the device itself and are never blocked. */
    val LOCAL_NAMES = setOf("localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0")

    // What firstListedName() and nextListedName() give when there is no name at a position of the line
    @PublishedApi internal const val NO_MORE_NAMES = -1
    @PublishedApi internal const val NOT_A_NAME_LIST = -2

    /**
     * Calls [action] with every rule of a blocklist [line]. A hosts line lists one or more names after its address, as
     * in "0.0.0.0 a.com b.com c.com" of HaGeZi's compressed hosts lists, and a dnsmasq line between its slashes, as in
     * "address=/a.com/b.com/0.0.0.0". Each name is a rule of its own. Any other line has at most one rule.
     * Inline, so reading a list of a million lines makes no lambda or list per line.
     */
    inline fun forEachRule(line: String, action: (BlocklistRule) -> Unit) {
        var name = firstListedName(line)
        if (name == NOT_A_NAME_LIST) {
            parseLine(line)?.let(action)
            return
        }
        while (name != NO_MORE_NAMES) {
            val end = listedNameEnd(line, name)
            listedName(line, name, end)?.let(action)
            name = nextListedName(line, end)
        }
    }

    /**
     * Where the first name of a hosts or dnsmasq [line] starts, [NO_MORE_NAMES] when the line blocks no name, or
     * [NOT_A_NAME_LIST] for any other line.
     */
    @PublishedApi
    internal fun firstListedName(line: String): Int {
        if (isDNSmasqLine(line)) {
            // local=/x/ and server=/x/ answer x locally, server=/x/1.2.3.4 sends it to another server
            if (!line.startsWith("address=/") && line[trimmedEnd(line) - 1] != '/') return NO_MORE_NAMES
            return line.indexOf('/') + 1
        }
        val end = addressEnd(line)
        if (end == -1) return NOT_A_NAME_LIST
        // Lists block a name with these addresses. Any other one sends the names to a server, which a blocklist can't.
        if (!isBlockingAddress(line, end)) return NO_MORE_NAMES
        return nameAfter(line, end)
    }

    /** Where the name at [start] of a hosts or dnsmasq [line] ends */
    @PublishedApi
    internal fun listedNameEnd(line: String, start: Int): Int {
        if (!isDNSmasqLine(line)) return tokenEnd(line, start)
        val slash = line.indexOf('/', start)
        return if (slash == -1) trimmedEnd(line) else slash
    }

    /** The rule for the name from [start] to [end] of a hosts or dnsmasq [line], or null when it is no name to block */
    @PublishedApi
    internal fun listedName(line: String, start: Int, end: Int): BlocklistRule? {
        if (!isDNSmasqLine(line)) return hostName(line, start, end)
        val domain = line.substring(start, end).trim().lowercase()
        return if (isValidDomainOrPattern(domain)) BlocklistRule.SuffixDomain(domain) else null
    }

    /** Where the name after the one that ends at [end] of a hosts or dnsmasq [line] starts, or [NO_MORE_NAMES] */
    @PublishedApi
    internal fun nextListedName(line: String, end: Int): Int {
        if (!isDNSmasqLine(line)) return nameAfter(line, end)
        // The names end at the last '/'. What follows it is the address.
        return if (end == line.length || line[end] != '/' || line.indexOf('/', end + 1) == -1) NO_MORE_NAMES else end + 1
    }

    /**
     * Parse a single line that is neither a hosts nor a dnsmasq line, see [forEachRule]
     * Returns a BlocklistRule if the line is valid, null otherwise
     */
    @PublishedApi
    internal fun parseLine(line: String): BlocklistRule? {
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
            '/' -> parseRegexFormat(trimmedLine)
            '0', '1', '2', ':', '*' -> parsePlainDomain(trimmedLine)
            else -> parseDomainFormat(trimmedLine)
        }
    }

    // Plain domains, wildcards and Pi-hole regexes
    private fun parseDomainFormat(line: String): BlocklistRule? =
        if (line.any { it in REGEX_CHARS }) {
            val modifiers = modifiersStart(line)
            if (modifiers != -1) parseWithModifiers(line, modifiers) else parsePiholeRegexFormat(line)
        } else if (line.contains('*')) {
            parseWildcardFormat(line)
        } else {
            parsePlainDomain(line)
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

    private fun isDNSmasqLine(line: String) = line.isNotEmpty() && line[0].let { it == 'a' || it == 'l' || it == 's' } &&
        (line.startsWith("address=/") || line.startsWith("local=/") || line.startsWith("server=/"))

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
     * Where the ABP modifiers of a rule without "||" start, as in "$xhr,denyallow=a.com|b.com" or "example.com$important",
     * or -1. In a regex "$" is the end of the name and only "|", ")", a space or a comment can follow it.
     */
    private fun modifiersStart(line: String): Int {
        var i = line.indexOf('$')
        while (i != -1) {
            if (i + 1 < line.length && line[i + 1] !in "|) \t#" && (i == 0 || line[i - 1] != '\\')) return i
            i = line.indexOf('$', i + 1)
        }
        return -1
    }

    /**
     * A browser rule such as "$xhr,3p,denyallow=a.com|b.com,domain=c.com" or "-ad-banner.$image". It is never a Pi-hole
     * regex: read as one, every name between its "|" blocked that whole name (google.com, youtube.com, discord.com...).
     * Only a name or wildcard before "$" is a DNS rule, and only with modifiers [withModifiers] keeps.
     */
    private fun parseWithModifiers(line: String, modifiers: Int): BlocklistRule? {
        val pattern = line.substring(0, modifiers)
        if (pattern.any { it in REGEX_CHARS }) return null
        val rule = (if (pattern.contains('*')) parseWildcardFormat(pattern) else parsePlainDomain(pattern)) ?: return null
        return withModifiers(rule, line, modifiers + 1)
    }

    /**
     * Parse regex format
     * Examples:
     * - /ad[s]?\..*\.com/
     * - /^ads?\./
     */
    private fun parseRegexFormat(line: String): BlocklistRule? {
        // A lone "/" starts and ends with the same slash, and "//" holds no pattern
        if (line.length < 3 || !line.startsWith("/") || !line.endsWith("/")) {
            return null
        }

        val pattern = line.substring(1, line.length - 1)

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
        if (!HostRegex.canMatchHostName(cleanLine)) return null
        // Nor can one alternative of a browser rule such as ".com/b.js|", whose "|" ends the address. A host regex has
        // no such alternative, and the others of such a line are names it would block whole.
        if (cleanLine.indexOf('|') != -1 &&
            HostRegex.alternatives(cleanLine).any { it.isEmpty() || !HostRegex.canMatchHostName(it) }) return null
        return BlocklistRule.RegexPattern(cleanLine)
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
     * Parse a domain list line, the first name of it
     * Examples:
     * - example.com
     * - example.com # comment
     */
    private fun parsePlainDomain(line: String): BlocklistRule? = hostName(line, 0, tokenEnd(line, 0))

    /**
     * The name from [start] to [end] of a hosts or domain list [line]
     * Examples:
     * - example.com
     * - *.example.com
     */
    private fun hostName(line: String, start: Int, end: Int): BlocklistRule? {
        val domain = line.substring(start, end).lowercase()
        if (domain in LOCAL_NAMES || isIpAddress(domain, 0, domain.length)) {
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

    /** Where the name at [start] of [line] ends: at whitespace or a '#' comment. No Regex or substring per line. */
    private fun tokenEnd(line: String, start: Int): Int {
        for (i in start until line.length) {
            val c = line[i]
            if (c == '#' || isSpace(c)) return i
        }
        return line.length
    }

    /** Where the next name of a hosts [line] starts after [end], or [NO_MORE_NAMES] at its end or comment */
    private fun nameAfter(line: String, end: Int): Int {
        var i = end
        while (i < line.length && isSpace(line[i])) i++
        return if (i == line.length || line[i] == '#') NO_MORE_NAMES else i
    }

    // The length of [line] without whitespace at its end
    private fun trimmedEnd(line: String): Int {
        var end = line.length
        while (end > 0 && isSpace(line[end - 1])) end--
        return end
    }

    // Char.isWhitespace(), which asks Character twice, only for the characters that can be whitespace
    private fun isSpace(c: Char): Boolean = if (c < '\u0080') c <= ' ' && c.isWhitespace() else c.isWhitespace()

    /** Where an IP address at the start of [line] ends, or -1 when the line does not start with one */
    private fun addressEnd(line: String): Int {
        for (i in line.indices) {
            val c = line[i]
            when {
                c == '#' || isSpace(c) -> return if (isIpAddress(line, 0, i)) i else -1
                // An IPv6 zone such as "%lo0" can hold any letter
                c == '%' -> return tokenEnd(line, i).takeIf { isIpAddress(line, 0, it) } ?: -1
                // Most lines are no hosts lines and stop here at their first characters
                !(c in '0'..'9' || c == '.' || c == ':' || c in 'a'..'f' || c in 'A'..'F') -> return -1
            }
        }
        return if (isIpAddress(line, 0, line.length)) line.length else -1
    }

    /**
     * Whether [line] from [start] to [end] is an IPv4 address such as "0.0.0.0" or an IPv6 one such as "::1" or
     * "fe80::1%lo0". A name of digits and dots is never a host name, as no top-level domain is a number.
     */
    private fun isIpAddress(line: String, start: Int, end: Int): Boolean {
        if (start == end) return false
        var colons = false
        var dots = 0
        var hex = false
        for (i in start until end) {
            when (line[i]) {
                ':' -> colons = true
                '.' -> dots++
                // An IPv6 zone such as "%lo0"
                '%' -> return colons
                in '0'..'9' -> {}
                in 'a'..'f', in 'A'..'F' -> hex = true
                else -> return false
            }
        }
        return colons || (!hex && dots == 3)
    }

    // The address before the names of a hosts line at the start of [line], [end] long
    private fun isBlockingAddress(line: String, end: Int): Boolean = when (end) {
        NO_ROUTE.length -> line.startsWith(NO_ROUTE)
        IPV4_LOOPBACK.length -> line.startsWith(IPV4_LOOPBACK)
        IPV6_LOOPBACK.length -> line.startsWith(IPV6_LOOPBACK)
        IPV6_NO_ROUTE.length -> line.startsWith(IPV6_NO_ROUTE)
        else -> false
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
