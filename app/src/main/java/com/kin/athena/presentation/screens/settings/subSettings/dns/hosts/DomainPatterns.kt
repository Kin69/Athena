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

import com.kin.athena.core.logging.Logger

/**
 * The wildcard and regex rules of the blocklists. A Regex on Android is an ICU pattern in native memory, and
 * browser lists such as EasyList or AdGuard Base made tens of thousands of them, which ran phones out of memory
 * at VPN start. Wildcards and regexes made of name characters, "." and ".*" are matched here as templates without a
 * Regex, and only the few real regexes are compiled.
 *
 * Every rule keeps the meaning it had as `Regex(pattern, IGNORE_CASE).matches(host)` for host names made of
 * letters, digits and ".-_".
 */
internal class DomainPatterns private constructor(
    // Templates without "*", by length and first character ('?' when the first character is any), see [templateKey]
    private val fixed: HashMap<Int, Array<String>>,
    // Templates with "*", by first character ('?' when it is "?" or "*")
    private val globs: HashMap<Char, Array<Array<String>>>,
    private val regexes: Array<Regex>,
    val templateCount: Int,
    val wildcardCount: Int,
) {
    val regexCount get() = regexes.size
    private val isEmpty = fixed.isEmpty() && globs.isEmpty() && regexes.isEmpty()

    /** [host] is lowercase without the trailing dot */
    fun matches(host: String): Boolean {
        if (isEmpty) return false
        val first = if (host.isEmpty()) ANY else foldChar(host[0])
        if (fixed.isNotEmpty()) {
            if (fixed[templateKey(host.length, first)]?.any { matchesFixed(it, host) } == true) return true
            if (first != ANY && fixed[templateKey(host.length, ANY)]?.any { matchesFixed(it, host) } == true) return true
        }
        if (globs.isNotEmpty()) {
            if (globs[first]?.any { matchesGlob(it, host) } == true) return true
            if (first != ANY && globs[ANY]?.any { matchesGlob(it, host) } == true) return true
        }
        for (regex in regexes) {
            if (regex.matches(host)) return true
        }
        return false
    }

    class Builder {
        private val templates = HashSet<String>()
        private val wildcards = HashSet<String>()
        private val regexes = LinkedHashSet<String>()

        /** A name with "*" for any run of characters, such as "ads.*.example.com". Its "." is a dot. */
        fun addWildcard(pattern: String) {
            wildcards.add(pattern.lowercase())
        }

        /** "a|b" matches a name when "a" or "b" does, so each alternative is a rule of its own */
        fun addRegex(pattern: String) {
            for (alternative in HostRegex.alternatives(pattern)) {
                if (alternative !== pattern && !HostRegex.canMatchHostName(alternative)) continue
                val template = HostRegex.toTemplate(alternative)
                if (template != null) templates.add(template) else regexes.add(alternative)
            }
        }

        /** Compiles the regexes, at most [MAX_REGEX_RULES]. A pattern that does not compile is skipped. */
        fun build(): DomainPatterns {
            val fixed = HashMap<Int, ArrayList<String>>()
            val globs = HashMap<Char, ArrayList<Array<String>>>()
            for (template in templates + wildcards) {
                if (template.indexOf('*') >= 0) {
                    val first = if (template[0] == '*') ANY else template[0]
                    globs.getOrPut(first) { ArrayList(2) }.add(template.split('*').toTypedArray())
                } else {
                    val first = if (template.isEmpty()) ANY else template[0]
                    fixed.getOrPut(templateKey(template.length, first)) { ArrayList(2) }.add(template)
                }
            }
            val compiled = ArrayList<Regex>(minOf(regexes.size, MAX_REGEX_RULES))
            var invalid = 0
            for (pattern in regexes) {
                if (compiled.size == MAX_REGEX_RULES) {
                    Logger.warn("Blocklist regex rules capped at $MAX_REGEX_RULES, ${regexes.size - MAX_REGEX_RULES - invalid} not used")
                    break
                }
                try {
                    compiled.add(Regex(pattern, RegexOption.IGNORE_CASE))
                } catch (e: Exception) {
                    invalid++
                    Logger.debug { "[Blocklist] Invalid regex pattern: $pattern ${e.message?.lineSequence()?.firstOrNull()}" }
                } catch (e: OutOfMemoryError) {
                    Logger.error("Out of memory compiling blocklist regex rules, ${compiled.size} used", e)
                    break
                }
            }
            if (invalid > 0) Logger.warn("Blocklist regex rules: $invalid invalid patterns skipped")
            return DomainPatterns(
                fixed = HashMap<Int, Array<String>>(fixed.size).apply { fixed.forEach { (key, list) -> put(key, list.toTypedArray()) } },
                globs = HashMap<Char, Array<Array<String>>>(globs.size).apply { globs.forEach { (key, list) -> put(key, list.toTypedArray()) } },
                regexes = compiled.toTypedArray(),
                templateCount = templates.size,
                wildcardCount = wildcards.size,
            )
        }
    }

    companion object {
        // Only a handful of real regexes are in the lists. Each one is matched against every DNS query.
        const val MAX_REGEX_RULES = 1000

        /** In a template, any one character except a line break, as "." in the regex. "*" is any run of them. */
        private const val ANY = '?'

        val EMPTY = Builder().build()

        private fun templateKey(length: Int, first: Char) = (length shl 16) or first.code

        // What IGNORE_CASE does for the characters of a name. The templates are lowercase ASCII.
        private fun foldChar(c: Char): Char =
            if (c.code < 128) c else Character.toLowerCase(Character.toUpperCase(c))

        // What "." does not match on Android (ICU): LF, VT, FF, CR, NEL, LS and PS
        private fun isLineBreak(c: Char) = c.code in 0x0A..0x0D || c.code == 0x85 || c.code == 0x2028 || c.code == 0x2029

        private fun charMatches(t: Char, h: Char) = if (t == ANY) !isLineBreak(h) else t == h || t == foldChar(h)

        private fun regionMatches(host: String, start: Int, part: String): Boolean {
            for (i in part.indices) {
                if (!charMatches(part[i], host[start + i])) return false
            }
            return true
        }

        private fun matchesFixed(template: String, host: String) =
            template.length == host.length && regionMatches(host, 0, template)

        /**
         * The parts between the "*"s, each found at its first place after the previous one. As every part has a
         * fixed length, the first place leaves the most room for the rest.
         */
        private fun matchesGlob(parts: Array<String>, host: String): Boolean {
            val first = parts[0]
            val last = parts[parts.size - 1]
            if (host.length < first.length + last.length) return false
            if (!regionMatches(host, 0, first) || !regionMatches(host, host.length - last.length, last)) return false
            var position = first.length
            val end = host.length - last.length
            for (i in 1 until parts.size - 1) {
                val part = parts[i]
                var found = -1
                for (start in position..end - part.length) {
                    if (regionMatches(host, start, part)) {
                        found = start
                        break
                    }
                }
                if (found < 0) return false
                position = found + part.length
            }
            // "*" does not run over a line break either, and the fixed parts and "?" never match one
            return host.none { isLineBreak(it) }
        }
    }
}

/**
 * Reads blocklist regexes without compiling them. Every judgement errs towards keeping the rule as a real Regex.
 */
internal object HostRegex {
    // The characters of a host name after lowercase(). With IGNORE_CASE the pattern's A-Z match them too.
    private fun isHostChar(c: Char) = c in 'a'..'z' || c in '0'..'9' || c == '.' || c == '-' || c == '_'

    private class Unsupported : RuntimeException(null, null, false, false)

    /**
     * False when the regex cannot match any name made of letters, digits and ".-_", as `matches()` uses it:
     * a required character such as "#", "/", "," or a space, or "^" after a character. Browser rules such as
     * `example.com,example.org##.ad` or `-ad-banner.$image` are like that. A construct this does not know keeps
     * the rule.
     */
    fun canMatchHostName(pattern: String): Boolean = try {
        Reader(pattern).run()
    } catch (e: Unsupported) {
        true
    }

    /**
     * The alternatives of a regex such as `$script,domain=a.com|b.org`, when this reads all of it. A regex with a
     * construct it does not know, such as a back reference, stays whole.
     */
    fun alternatives(pattern: String): List<String> {
        if (pattern.indexOf('|') < 0) return listOf(pattern)
        try {
            Reader(pattern).run()
        } catch (e: Unsupported) {
            return listOf(pattern)
        }
        val result = ArrayList<String>()
        var depth = 0
        var start = 0
        var i = 0
        while (i < pattern.length) {
            when (pattern[i]) {
                '\\' -> i++
                '[' -> {
                    // Reader accepted the class, so it holds no nested class and ends at the first plain "]"
                    i++
                    if (pattern[i] == '^') i++
                    while (pattern[i] != ']') {
                        if (pattern[i] == '\\') i++
                        i++
                    }
                }
                '(' -> depth++
                ')' -> depth--
                '|' -> if (depth == 0) {
                    result.add(pattern.substring(start, i))
                    start = i + 1
                }
            }
            i++
        }
        result.add(pattern.substring(start))
        return result
    }

    /**
     * The regex as a template of lowercase characters, '?' for any character and '*' for any run of characters,
     * when it is only ASCII letters, digits, "-", "_", "\.", "." and ".*" with an optional "^" and "$".
     * Null for any other regex.
     */
    fun toTemplate(pattern: String): String? {
        var start = 0
        var end = pattern.length
        if (end > 0 && pattern[0] == '^') start = 1
        if (end > start && pattern[end - 1] == '$' && !isEscaped(pattern, end - 1)) end--
        val template = StringBuilder(end - start)
        var i = start
        while (i < end) {
            val c = pattern[i]
            when {
                c == '\\' -> {
                    if (i + 1 >= end) return null
                    val escaped = pattern[i + 1]
                    if (escaped != '.' && escaped != '-' && escaped != '_') return null
                    template.append(escaped)
                    i++
                }
                c == '.' -> {
                    val next = if (i + 1 < end) pattern[i + 1] else ' '
                    when (next) {
                        '*' -> template.append('*')
                        '+' -> template.append("?*")
                        '?', '{' -> return null
                        else -> template.append('?')
                    }
                    if (next == '*' || next == '+') {
                        i++
                        // A lazy ".*?" matches the same names, a possessive ".*+" does not
                        val after = if (i + 1 < end) pattern[i + 1] else ' '
                        if (after == '+' || after == '*' || after == '{') return null
                        if (after == '?') i++
                    }
                }
                c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_' -> template.append(c)
                c in 'A'..'Z' -> template.append(c + 32)
                else -> return null
            }
            i++
        }
        return template.toString()
    }

    private fun isEscaped(pattern: String, index: Int): Boolean {
        var backslashes = 0
        var i = index - 1
        while (i >= 0 && pattern[i] == '\\') {
            backslashes++
            i--
        }
        return backslashes % 2 == 1
    }

    /**
     * What a part of the regex can match, as a set of shapes. A shape is a bit index: 1 = consumes characters,
     * 2 = holds a "^" that needs nothing consumed before it, 4 = holds a "$" that needs nothing consumed after it.
     */
    private const val EMPTY = 1 shl 0
    private const val CHAR = 1 shl 1
    private const val START = 1 shl 2
    private const val END = 1 shl 4

    private fun sequence(a: Int, b: Int): Int {
        var result = 0
        for (i in 0..7) {
            if (a and (1 shl i) == 0) continue
            for (j in 0..7) {
                if (b and (1 shl j) == 0) continue
                if (i and 4 != 0 && j and 1 != 0) continue // "$" with characters after it
                if (j and 2 != 0 && i and 1 != 0) continue // "^" with characters before it
                result = result or (1 shl (i or j))
            }
        }
        return result
    }

    private fun repeat(a: Int): Int {
        var result = EMPTY
        while (true) {
            val next = result or sequence(result, a)
            if (next == result) return result
            result = next
        }
    }

    private fun canBeHostChar(c: Char) = isHostChar(c) || c in 'A'..'Z' || c.code >= 128

    private class Reader(private val p: String) {
        private var i = 0
        private var depth = 0

        fun run(): Boolean {
            val shapes = alternation()
            if (i != p.length) throw Unsupported()
            return shapes != 0
        }

        private fun alternation(): Int {
            var shapes = sequenceOfAtoms()
            while (i < p.length && p[i] == '|') {
                i++
                shapes = shapes or sequenceOfAtoms()
            }
            return shapes
        }

        private fun sequenceOfAtoms(): Int {
            var shapes = EMPTY
            while (i < p.length && p[i] != '|' && p[i] != ')') {
                shapes = sequence(shapes, quantified(atom()))
            }
            return shapes
        }

        private fun quantified(atom: Int): Int {
            if (i >= p.length) return atom
            val shapes = when (p[i]) {
                '*' -> { i++; repeat(atom) }
                '+' -> { i++; sequence(atom, repeat(atom)) }
                '?' -> { i++; EMPTY or atom }
                '{' -> {
                    val close = p.indexOf('}', i)
                    if (close < 0) throw Unsupported()
                    val bounds = p.substring(i + 1, close).split(',')
                    if (bounds.size > 2 || bounds.any { b -> b.any { it !in '0'..'9' } } || bounds[0].isEmpty()) throw Unsupported()
                    val min = bounds[0].toIntOrNull() ?: throw Unsupported()
                    val max = if (bounds.size == 1) min else bounds[1].toIntOrNull()
                    i = close + 1
                    when {
                        max == 0 -> EMPTY
                        min == 0 -> repeat(atom)
                        else -> sequence(atom, repeat(atom))
                    }
                }
                else -> return atom
            }
            // Lazy and possessive forms can only match less
            if (i < p.length && (p[i] == '?' || p[i] == '+')) i++
            if (i < p.length && (p[i] == '*' || p[i] == '+' || p[i] == '?' || p[i] == '{')) throw Unsupported()
            return shapes
        }

        private fun atom(): Int {
            val c = p[i++]
            return when (c) {
                '(' -> {
                    if (i < p.length && p[i] == '?') {
                        if (i + 1 < p.length && p[i + 1] == ':') i += 2 else throw Unsupported()
                    }
                    if (++depth > 50) throw Unsupported()
                    val shapes = alternation()
                    depth--
                    if (i >= p.length || p[i] != ')') throw Unsupported()
                    i++
                    shapes
                }
                '[' -> characterClass()
                '.' -> CHAR
                '^' -> START
                '$' -> END
                '\\' -> escape()
                '*', '+', '?', '{' -> throw Unsupported()
                else -> if (canBeHostChar(c)) CHAR else 0
            }
        }

        private fun escape(): Int {
            if (i >= p.length) throw Unsupported()
            val c = p[i++]
            return when (c) {
                'd', 'D', 'w', 'W', 'S' -> CHAR
                's' -> 0
                'b', 'B' -> EMPTY
                'A' -> START
                'z', 'Z' -> END
                else -> when {
                    c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' -> throw Unsupported()
                    canBeHostChar(c) -> CHAR
                    else -> 0
                }
            }
        }

        // A class can match a host character. Anything unusual, such as a nested class, keeps the rule.
        private fun characterClass(): Int {
            val negated = i < p.length && p[i] == '^'
            if (negated) i++
            if (i >= p.length || p[i] == ']') throw Unsupported()
            val singles = StringBuilder()
            val ranges = ArrayList<CharRange>()
            var digit = false
            var word = false
            var notDigit = false
            var notWord = false
            var notSpace = false
            var nonAscii = false
            var previous: Char? = null
            while (true) {
                if (i >= p.length) throw Unsupported()
                var c = p[i++]
                if (c == ']') break
                if (c == '[' || c == '&' || c == '{' || c == '}') throw Unsupported()
                if (c == '\\') {
                    if (i >= p.length) throw Unsupported()
                    c = p[i++]
                    when (c) {
                        'd' -> { digit = true; previous = null; continue }
                        'w' -> { word = true; previous = null; continue }
                        'D' -> { notDigit = true; previous = null; continue }
                        'W' -> { notWord = true; previous = null; continue }
                        'S' -> { notSpace = true; previous = null; continue }
                        's' -> { previous = null; continue }
                    }
                    if (c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9') throw Unsupported()
                } else if (c == '-' && previous != null && i < p.length && p[i] != ']') {
                    var to = p[i++]
                    if (to == '[') throw Unsupported()
                    if (to == '\\') {
                        if (i >= p.length) throw Unsupported()
                        to = p[i++]
                        if (to in 'a'..'z' || to in 'A'..'Z' || to in '0'..'9') throw Unsupported()
                    }
                    if (to < previous) throw Unsupported()
                    ranges.add(previous..to)
                    if (to.code >= 128) nonAscii = true
                    previous = null
                    continue
                }
                singles.append(c)
                if (c.code >= 128) nonAscii = true
                previous = c
            }

            fun contains(c: Char) = singles.indexOf(c) >= 0 || ranges.any { c in it } ||
                (digit && c in '0'..'9') || (word && (c.isLetterOrDigit() || c == '_')) ||
                (notDigit && c !in '0'..'9') || (notWord && !(c.isLetterOrDigit() || c == '_')) || notSpace

            val hostChars = "abcdefghijklmnopqrstuvwxyz0123456789.-_"
            val possible = if (negated) {
                // IGNORE_CASE can only take more characters out of a negated class
                hostChars.any { !contains(it) }
            } else {
                nonAscii || hostChars.any { contains(it) || contains(it.uppercaseChar()) }
            }
            return if (possible) CHAR else 0
        }
    }
}
