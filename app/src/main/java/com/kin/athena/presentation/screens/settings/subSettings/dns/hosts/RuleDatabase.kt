/* Copyright (C) 2024 Charles Lombardo <clombardo169@gmail.com>
 *
 * Derived from DNS66:
 * Copyright (C) 2016 - 2019 Julian Andres Klode <jak@jak-linux.org>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */


package com.kin.athena.presentation.screens.settings.subSettings.dns.hosts

import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.Shell
import com.kin.athena.presentation.config
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.BufferedReader
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.OutputStream
import java.io.Reader
import java.io.Writer
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Arrays
import java.util.concurrent.atomic.AtomicLong
import javax.inject.Singleton

@Singleton
class RuleDatabase {

    companion object {
        private const val IPV4_LOOPBACK = "127.0.0.1"
        private const val IPV6_LOOPBACK = "::1"
        private const val NO_ROUTE = "0.0.0.0"

        // Process-wide because root mode has its own RuleDatabase
        private val parseLock = Mutex()

        // FNV-1a, 64 bit. With a million listed names, an unlisted name matches by chance about once in 2^44 lookups.
        private const val FNV_OFFSET = -0x340d631b7bdddcdbL // 0xcbf29ce484222325
        private const val FNV_PRIME = 0x100000001b3L

        private val NO_HASHES = LongArray(0)

        private val NOTHING_LOADED = Hashes.NONE.let { none ->
            Snapshot(none, none, none, none, none, none, none, DomainPatterns.EMPTY, inputs = null)
        }

        // The overflow of a HashList past its first array, in steps that are never copied to grow
        private const val CHUNK_SIZE = 16384

        // A reload is sized for the last load's lists plus this share (1/64), so lists that grew a little still fit
        private const val ROOM_SHIFT = 6
        private const val ROOM_MIN = 1024

        // What verdict() found for a name
        private const val UNLISTED = 0
        private const val BLOCKED = 1
        private const val ALLOWED = 2

        // Hosts-format lists list these too; in root mode's hosts file they must keep pointing at the device
        private val LOCAL_NAMES = setOf("localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0")

        // Lists that ran out of memory are loaded again only when they change or after this time
        private const val OUT_OF_MEMORY_RETRY_MILLIS = 60 * 60 * 1000L

        // Root mode's DNS filter rules (dnsfilter.c): this header, then RULE_SETS counts and padding to 48 bytes
        private val RULES_MAGIC = "ATHDNS01".toByteArray(Charsets.US_ASCII)
        private const val RULES_HEADER_SIZE = 48

        /** The users of [retain]: the VPN's DNS and server name checks, and root mode while it writes its hosts file */
        const val USER_VPN = "vpn"
        const val USER_HOSTS = "hosts"

        private fun hash(name: String, start: Int): Long {
            var hash = FNV_OFFSET
            for (i in start until name.length) {
                hash = (hash xor name[i].code.toLong()) * FNV_PRIME
            }
            return hash
        }

        private fun flush(buffer: ByteBuffer, out: OutputStream) {
            out.write(buffer.array(), 0, buffer.position())
            buffer.clear()
        }

        // The first array of a HashList that gets [size] hashes again
        private fun room(size: Int): Int = if (size == 0) 0 else size + (size shr ROOM_SHIFT) + ROOM_MIN

        @Deprecated("Use BlocklistParser.parseLine() instead")
        fun parseLine(line: String): String? {
            if (line.isEmpty() || line.isBlank()) {
                return null
            }

            var endOfLine = line.indexOf('#')
            if (endOfLine == -1) {
                endOfLine = line.length
            }

            if (endOfLine <= 0) {
                return null
            }

            var startOfHost = 0
            val ipv4LoopbackIndex = line.lastIndexOf(IPV4_LOOPBACK)
            if (ipv4LoopbackIndex != -1) {
                startOfHost += (ipv4LoopbackIndex + IPV4_LOOPBACK.length)
            }
            if (startOfHost == 0) {
                val ipv6LoopbackIndex = line.lastIndexOf(IPV6_LOOPBACK)
                if (ipv6LoopbackIndex != -1) {
                    startOfHost += (ipv6LoopbackIndex + IPV6_LOOPBACK.length)
                }
            }
            if (startOfHost == 0) {
                val noRouteIndex = line.lastIndexOf(NO_ROUTE)
                if (noRouteIndex != -1) {
                    startOfHost += (noRouteIndex + NO_ROUTE.length)
                }
            }

            if (startOfHost >= endOfLine) {
                return null
            }

            while (startOfHost < endOfLine && Character.isWhitespace(line[startOfHost])) {
                startOfHost++
            }
            while (startOfHost < endOfLine && Character.isWhitespace(line[endOfLine - 1])) {
                endOfLine--
            }

            val host = line.substring(startOfHost, endOfLine).lowercase()
            if (host.isEmpty() || host.any { Character.isWhitespace(it) }) {
                return null
            }
            return host
        }
    }

    // Number of blocked names, shown on the DNS screen. Kept when the rules are dropped, see [release].
    val blockedCount = MutableStateFlow(0)

    /**
     * Sorted 64-bit name hashes, searched with a binary search. About 8 MB per million names. [allowExact] and
     * [allowWithSubdomains] are the allowlists and allow exceptions; the ABP rules of the other lists are tiered as in
     * AdGuard Home: [importantAllow] ("@@||x^$important"), [important] ("||x^$important"), [listAllow] ("@@||x^").
     */
    private class Snapshot(
        val exact: Hashes,
        val withSubdomains: Hashes,
        val allowExact: Hashes,
        val allowWithSubdomains: Hashes,
        val importantAllow: Hashes,
        val important: Hashes,
        val listAllow: Hashes,
        val patterns: DomainPatterns,
        // The inputs these rules were loaded from, null when they must be read again on the next load
        val inputs: Long?,
    )

    /**
     * The first [size] values of [values], sorted and without duplicates. The rest of [values] is room a load left
     * unused, so the array it sorted in place is kept instead of a copy.
     */
    private class Hashes(private val values: LongArray, val size: Int) {
        fun indexOf(hash: Long): Int = if (size == 0) -1 else Arrays.binarySearch(values, 0, size, hash)

        fun has(hash: Long): Boolean = indexOf(hash) >= 0

        /** Writes the hashes in order, little-endian, through [buffer] (emptied into [out] whenever it is full). */
        fun write(buffer: ByteBuffer, out: OutputStream) {
            for (i in 0 until size) {
                if (buffer.remaining() < Long.SIZE_BYTES) flush(buffer, out)
                buffer.putLong(values[i])
            }
        }

        /** [name] or one of its parent domains is listed. A single label such as "com" is never matched. */
        fun hasDomainOrParent(name: String, nameHash: Long): Boolean {
            if (size == 0) return false
            if (has(nameHash)) return true
            var start = name.indexOf('.') + 1
            while (start > 0 && name.indexOf('.', start) != -1) {
                if (has(hash(name, start))) return true
                start = name.indexOf('.', start) + 1
            }
            return false
        }

        companion object {
            val NONE = Hashes(NO_HASHES, 0)
        }
    }

    /**
     * Hashes as they are read: a first array of [capacity], then chunks that are never copied to grow, so a list of a
     * million names never holds a million boxed values or two copies of itself.
     */
    private class HashList(capacity: Int) {
        private var first = if (capacity > 0) LongArray(capacity) else NO_HASHES
        private var chunks = ArrayList<LongArray>()
        // False once dropping the duplicates of a full first array freed too little room to try again
        private var compactable = true
        var size = 0
            private set

        fun add(hash: Long) {
            if (size == first.size && compactable && chunks.isEmpty() && size > 0) compact()
            if (size < first.size) {
                first[size++] = hash
                return
            }
            val overflow = size - first.size
            if (overflow % CHUNK_SIZE == 0) chunks.add(LongArray(CHUNK_SIZE))
            chunks[overflow / CHUNK_SIZE][overflow % CHUNK_SIZE] = hash
            size++
        }

        /**
         * Lists that overlap, such as Pro and Pro++, repeat most names: a full first array drops its duplicates in
         * place, so the rest of the names still fit in it.
         */
        private fun compact() {
            Arrays.sort(first, 0, size)
            var count = 0
            for (i in 0 until size) {
                if (count == 0 || first[count - 1] != first[i]) first[count++] = first[i]
            }
            compactable = size - count >= (first.size shr 4)
            size = count
        }

        /**
         * Sorted, without duplicates and without the hashes in the sorted [remove]. Empties the list. Sorted in place
         * when everything fit in the first array, which a reload of the same lists does.
         */
        fun toSorted(remove: Hashes = Hashes.NONE): Hashes {
            val hashes: LongArray
            if (chunks.isEmpty()) {
                hashes = first
            } else {
                // One exact copy; each part is let go once it is copied
                hashes = LongArray(size)
                System.arraycopy(first, 0, hashes, 0, first.size)
                var at = first.size
                first = NO_HASHES
                for (i in chunks.indices) {
                    val count = minOf(CHUNK_SIZE, size - at)
                    System.arraycopy(chunks[i], 0, hashes, at, count)
                    chunks[i] = NO_HASHES
                    at += count
                }
            }
            val total = size
            first = NO_HASHES
            chunks = ArrayList()
            size = 0

            Arrays.sort(hashes, 0, total)
            var count = 0
            for (i in 0 until total) {
                val hash = hashes[i]
                if ((count == 0 || hashes[count - 1] != hash) && !remove.has(hash)) {
                    hashes[count++] = hash
                }
            }
            // Room left by the sizing (up to twice what room() adds, for lists that got a little shorter) is kept;
            // more, as left by duplicates of lists that overlap, is not
            val unused = hashes.size - count
            return Hashes(if (unused <= (count shr (ROOM_SHIFT - 1)) + ROOM_MIN) hashes else hashes.copyOf(count), count)
        }
    }

    // Sized from the last load, so a reload of the same lists neither grows nor copies the arrays
    private class Build(sizes: IntArray) {
        val exact = HashList(room(sizes[0]))
        val withSubdomains = HashList(room(sizes[1]))
        val allowExact = HashList(room(sizes[2]))
        val allowWithSubdomains = HashList(room(sizes[3]))
        val importantAllow = HashList(room(sizes[4]))
        val important = HashList(room(sizes[5]))
        val listAllow = HashList(room(sizes[6]))
        val patterns = DomainPatterns.Builder()

        // The "$badfilter" rules of every list, applied when all lists are read
        val badWithSubdomains = HashList(0)
        val badImportantAllow = HashList(0)
        val badImportant = HashList(0)
        val badListAllow = HashList(0)

        // False when a list could not be read to the end or has no fingerprint, so the next load reads the lists again
        var complete = true
    }

    // Replaced as a whole, so lookups on the tunnel thread never see a half-loaded rule set
    @Volatile
    private var snapshot = NOTHING_LOADED
    private val requested = AtomicLong(0)
    private var completed = 0L // guarded by parseLock

    // Guarded by itself: who checks names with the rules now, see retain()
    private val users = HashSet<String>()

    // Guarded by parseLock: the inputs [blockedCount] was counted from, also after the rules were dropped
    private var countedInputs: Long? = null

    // Guarded by parseLock: how many hashes the last load kept in each array, the sizes of the next one
    private var lastSizes = IntArray(7)

    // Guarded by parseLock: the inputs of the last load that ran out of memory, and its SystemClock.elapsedRealtime()
    private var outOfMemoryInputs: Long? = null
    private var outOfMemoryAt = 0L

    /**
     * Hosts-file and plain-domain lines block only that name. ABP "||x^", wildcard "*.x" and dnsmasq "address=/x/",
     * "local=/x/" and "server=/x/" lines block the name and its subdomains. Allow rules (allowlists, "@@||x^", allow
     * exceptions) win over blocks, except
     * that "||x^$important" wins over "@@||x^". Allowlists, allow exceptions and "@@||x^$important" always win.
     */
    fun isBlocked(host: String): Boolean = verdict(host) == BLOCKED

    /** An allow rule decides [host]: [isBlocked] is false because of it, whatever the block rules say. */
    fun isAllowed(host: String): Boolean = verdict(host) == ALLOWED

    private fun verdict(host: String): Int {
        val lowerHost = host.lowercase().trimEnd('.')
        val current = snapshot
        val hostHash = hash(lowerHost, 0)

        // Check if whitelisted first
        if (current.allowExact.has(hostHash) || current.allowWithSubdomains.hasDomainOrParent(lowerHost, hostHash) ||
            current.importantAllow.hasDomainOrParent(lowerHost, hostHash)
        ) {
            return ALLOWED
        }
        if (current.important.hasDomainOrParent(lowerHost, hostHash)) {
            return BLOCKED
        }
        if (current.listAllow.hasDomainOrParent(lowerHost, hostHash)) {
            return ALLOWED
        }

        // Check the listed names
        if (current.exact.has(hostHash) || current.withSubdomains.hasDomainOrParent(lowerHost, hostHash)) {
            return BLOCKED
        }

        // Check the wildcard and regex rules
        return if (current.patterns.matches(lowerHost)) BLOCKED else UNLISTED
    }

    /**
     * Root mode's hosts file: "0.0.0.0 name" once for each name of the DENY lists and deny exceptions that the loaded
     * rules block, then [extra]. A hosts file holds exact names only, so wildcard and regex rules are left out.
     * Returns the number of names written.
     */
    fun writeHosts(writer: Writer, allowed: (String) -> Boolean, extra: List<String>): Int {
        val current = snapshot
        // One flag per loaded name instead of a set of a million strings
        val writtenExact = BooleanArray(current.exact.size)
        val writtenWithSubdomains = BooleanArray(current.withSubdomains.size)
        val writtenExtra = HashSet<String>()
        var count = 0

        fun write(name: String) {
            val nameHash = hash(name, 0)
            val i = current.exact.indexOf(nameHash)
            val j = current.withSubdomains.indexOf(nameHash)
            if (i < 0 && j < 0) {
                if (!writtenExtra.add(name)) return
            } else {
                if ((i >= 0 && writtenExact[i]) || (j >= 0 && writtenWithSubdomains[j])) return
                if (i >= 0) writtenExact[i] = true
                if (j >= 0) writtenWithSubdomains[j] = true
            }
            writer.write("0.0.0.0 ")
            writer.write(name)
            writer.write("\n")
            count++
        }

        fun writeIfBlocked(name: String) {
            if (name !in LOCAL_NAMES && isBlocked(name) && !allowed(name)) write(name)
        }

        for (item in config.hosts.items) {
            if (item.state != HostState.DENY) continue
            val reader = try {
                FileHelper.openItemFile(item)
            } catch (e: FileNotFoundException) {
                continue
            }
            if (reader == null) {
                if (!item.isDownloadable()) writeIfBlocked(item.data.lowercase())
                continue
            }
            try {
                BufferedReader(reader, 65536).use { lines ->
                    var line = lines.readLine()
                    while (line != null) {
                        when (val rule = BlocklistParser.parseLine(line)) {
                            is BlocklistRule.PlainDomain -> writeIfBlocked(rule.domain)
                            is BlocklistRule.SuffixDomain -> writeIfBlocked(rule.domain)
                            else -> {}
                        }
                        line = lines.readLine()
                    }
                }
            } catch (e: IOException) {
                Logger.error("${item.title}: Failed to read for the hosts file", e)
            }
        }
        for (exception in config.hosts.exceptions) {
            if (exception.state == HostState.DENY) writeIfBlocked(exception.data.lowercase())
        }
        // Not in the loaded rules, so isBlocked() can't confirm them
        for (name in extra) {
            if (!allowed(name)) write(name)
        }
        return count
    }


    /**
     * Root mode's DNS filter rules (dnsfilter.c): the loaded hashes in the order [verdict] checks them, then Domain
     * Management's [allow] and [block] names, which also cover their subdomains. Little-endian: "ATHDNS01", the 9
     * counts, 4 bytes of padding, then each set sorted. Wildcard and regex rules are left out, as in the hosts file.
     * Returns the number of hashes written.
     */
    fun writeRules(out: OutputStream, allow: Collection<String>, block: Collection<String>): Int {
        val current = snapshot
        val custom = listOf(allow, block).map { names ->
            val list = HashList(names.size)
            names.forEach { list.add(hash(it.lowercase().trimEnd('.'), 0)) }
            list.toSorted()
        }
        val sets = listOf(
            current.exact, current.withSubdomains, current.allowExact, current.allowWithSubdomains,
            current.importantAllow, current.important, current.listAllow, custom[0], custom[1]
        )
        val buffer = ByteBuffer.allocate(65536).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(RULES_MAGIC)
        sets.forEach { buffer.putInt(it.size) }
        while (buffer.position() < RULES_HEADER_SIZE) buffer.put(0)
        sets.forEach { it.write(buffer, out) }
        flush(buffer, out)
        return sets.sumOf { it.size }
    }

    /**
     * [user] checks names with the rules from now on (one of the USER_ constants): [initialize] loads them and they stay
     * loaded until [release]. Without a user, a load only counts the rules for the DNS screen, as nothing checks names.
     */
    fun retain(user: String) {
        val added = synchronized(users) { users.add(user) }
        if (added) Logger.debug { "[Blocklist] Rules retained by $user" }
    }

    /** [user] no longer checks names. When it was the last one the rules are dropped; [blockedCount] stays. */
    fun release(user: String) {
        synchronized(users) {
            if (!users.remove(user)) return
            if (users.isNotEmpty()) return
            snapshot = NOTHING_LOADED
        }
        Logger.debug { "[Blocklist] Rules released by $user, none loaded now" }
    }

    private fun isRetained(): Boolean = synchronized(users) { users.isNotEmpty() }

    @Throws(InterruptedException::class)
    suspend fun initialize(progressCallback: (suspend (Int) -> Unit)? = null) {
        val ticket = requested.incrementAndGet()
        parseLock.withLock {
            // A run that started after this request has already loaded everything it asked for
            if (completed >= ticket) {
                Logger.debug { "[Blocklist] Skipping rebuild, ticket=$ticket already covered by completed=$completed" }
                return@withLock
            }
            val covers = requested.get()
            val inputs = inputSignature()
            if (inputs != null && inputs == outOfMemoryInputs &&
                SystemClock.elapsedRealtime() - outOfMemoryAt < OUT_OF_MEMORY_RETRY_MILLIS
            ) {
                Logger.debug { "[Blocklist] Skipping rebuild, the same lists ran out of memory ${(SystemClock.elapsedRealtime() - outOfMemoryAt) / 1000} s ago" }
                completed = covers
                return@withLock
            }
            // Also true when every download was answered "not modified". Without a user only the count is needed.
            val keep = isRetained()
            if (inputs != null && (inputs == snapshot.inputs || (!keep && inputs == countedInputs))) {
                Logger.debug { "[Blocklist] Skipping rebuild, no list file or exception changed since the last load (keep=$keep)" }
                completed = covers
                return@withLock
            }
            try {
                rebuild(inputs, keep, progressCallback)
            } catch (e: OutOfMemoryError) {
                // The half-built rules are dropped and the loaded ones stay in use
                Logger.error("Out of memory loading the domain rules, keeping the ${blockedCount.value} loaded ones", e)
                // The requests waiting for this load would run out of memory the same way
                completed = covers
                outOfMemoryInputs = inputs
                outOfMemoryAt = SystemClock.elapsedRealtime()
                return@withLock
            }
            completed = covers
            outOfMemoryInputs = null
        }
    }

    /**
     * A fingerprint of what a load reads: each list's location, state and content, and the exceptions. The content is the
     * SHA-256 recorded at the download, so the same bytes downloaded again count as unchanged; a file without a valid
     * record counts by its size and time. Null when the lists changed while it was taken.
     */
    private fun inputSignature(): Long? {
        var signature = FNV_OFFSET
        fun add(value: String) {
            for (c in value) {
                signature = (signature xor c.code.toLong()) * FNV_PRIME
            }
            // Separator, so "ab" + "c" differs from "a" + "bc"
            signature = (signature xor 0x1fL) * FNV_PRIME
        }

        try {
            for (item in config.hosts.items) {
                if (item.state == HostState.IGNORE) continue
                add(item.data)
                add(item.state.name)
                val file = FileHelper.getItemFile(item)
                if (file != null) {
                    val hash = FileHelper.readItemHash(file)
                    if (hash != null) {
                        add(hash)
                    } else {
                        add(file.length().toString())
                        add(file.lastModified().toString())
                    }
                }
            }
            add("exceptions")
            for (exception in config.hosts.exceptions) {
                add(exception.data)
                add(exception.state.name)
            }
        } catch (e: ConcurrentModificationException) {
            Logger.debug { "[Blocklist] Lists changed while taking their fingerprint" }
            return null
        }
        return signature
    }

    @Throws(InterruptedException::class)
    private suspend fun rebuild(inputs: Long?, keep: Boolean, progressCallback: (suspend (Int) -> Unit)?) {
        val startedAt = System.currentTimeMillis()

        val sortedHostItems = config.hosts.items
            .mapNotNull {
                if (it.state != HostState.IGNORE) it else null
            }
            .sortedBy { it.state.ordinal }

        // The loaded rules keep blocking until the new ones replace them
        val build = Build(lastSizes)

        val totalItems = sortedHostItems.size
        Logger.debug {
            "[Blocklist] Loading domain rules lists=$totalItems of ${config.hosts.items.size} " +
                "exceptions=${config.hosts.exceptions.size} keep=$keep"
        }
        for ((index, item) in sortedHostItems.withIndex()) {
            if (Thread.interrupted()) {
                throw InterruptedException("Interrupted")
            }
            loadItem(build, item)

            // Report progress: 75-95% for parsing
            progressCallback?.invoke(75 + ((index + 1) * 20) / totalItems.coerceAtLeast(1))
        }

        // Exceptions come last and the last one for a name wins. A deny exception also beats an allowlist.
        val exceptionStates = HashMap<String, HostState>()
        for (exception in config.hosts.exceptions) {
            if (Thread.interrupted()) {
                throw InterruptedException("Interrupted")
            }
            if (exception.state != HostState.IGNORE) {
                exceptionStates[exception.data.lowercase()] = exception.state
            }
        }
        val deniedByException = HashList(exceptionStates.size)
        for ((name, state) in exceptionStates) {
            if (state == HostState.ALLOW) {
                build.allowExact.add(hash(name, 0))
            } else {
                build.exact.add(hash(name, 0))
                deniedByException.add(hash(name, 0))
            }
        }
        val parsedAt = System.currentTimeMillis()

        val exact = build.exact.toSorted()
        val withSubdomains = build.withSubdomains.toSorted(remove = build.badWithSubdomains.toSorted())
        val important = build.important.toSorted(remove = build.badImportant.toSorted())
        val patterns = build.patterns.build()
        val loadedInputs = if (build.complete) inputs else null
        val newSnapshot = Snapshot(
            exact = exact,
            withSubdomains = withSubdomains,
            allowExact = build.allowExact.toSorted(remove = deniedByException.toSorted()),
            allowWithSubdomains = build.allowWithSubdomains.toSorted(),
            importantAllow = build.importantAllow.toSorted(remove = build.badImportantAllow.toSorted()),
            important = important,
            listAllow = build.listAllow.toSorted(remove = build.badListAllow.toSorted()),
            patterns = patterns,
            inputs = loadedInputs,
        )
        // Without duplicates: a full first array drops them while it is read, see HashList.compact()
        lastSizes = newSnapshot.run {
            intArrayOf(exact.size, withSubdomains.size, allowExact.size, allowWithSubdomains.size, importantAllow.size, important.size, listAllow.size)
        }
        // A user that came while this load ran gets these rules; the old ones are let go here
        val kept = synchronized(users) {
            if (users.isNotEmpty()) snapshot = newSnapshot
            users.isNotEmpty()
        }
        countedInputs = loadedInputs
        blockedCount.value = exact.size + withSubdomains.size + important.size
        val totalRules = exact.size + withSubdomains.size + important.size + patterns.templateCount + patterns.wildcardCount + patterns.regexCount
        val allowed = newSnapshot.allowExact.size + newSnapshot.allowWithSubdomains.size + newSnapshot.importantAllow.size + newSnapshot.listAllow.size
        Logger.info(
            "Domain rules loaded: $totalRules total (${exact.size} domains, ${withSubdomains.size} with subdomains, ${important.size} important, " +
                "${patterns.wildcardCount} wildcards, ${patterns.templateCount} regex as templates, ${patterns.regexCount} compiled regex, $allowed whitelisted)"
        )
        Logger.debug {
            "[Blocklist] Domain rules loaded in ${System.currentTimeMillis() - startedAt} ms " +
                "(sort ${System.currentTimeMillis() - parsedAt} ms) hashBytes=${8L * (exact.size + withSubdomains.size + important.size + allowed)} " +
                "kept=$kept"
        }
    }

    @Throws(InterruptedException::class)
    private fun loadItem(build: Build, item: HostFile) {
        if (item.state == HostState.IGNORE) {
            return
        }
        // A file picked in the system picker has no size or time in the fingerprint, so it is read on every load
        if (item.data.startsWith("content://")) {
            build.complete = false
        }

        val reader = try {
            FileHelper.openItemFile(item)
        } catch (e: FileNotFoundException) {
            Logger.warn("${item.title}: File not found, skipping")
            return
        }

        if (reader == null) {
            addHost(build, item, item.data.lowercase())
        } else {
            loadReader(build, item, reader)
        }
    }

    private fun addHost(build: Build, item: Host, host: String, withSubdomains: Boolean = false) {
        when (item.state) {
            HostState.ALLOW -> (if (withSubdomains) build.allowWithSubdomains else build.allowExact).add(hash(host, 0))
            HostState.DENY -> (if (withSubdomains) build.withSubdomains else build.exact).add(hash(host, 0))
            else -> {}
        }
    }

    @Throws(InterruptedException::class)
    private fun loadReader(build: Build, item: Host, reader: Reader) {
        var count = 0
        var wildcardCount = 0
        var regexCount = 0
        var whitelistCount = 0
        var badFilterCount = 0
        val isDeny = item.state == HostState.DENY

        try {
            Logger.debug("Loading rules from ${item.title}")
            BufferedReader(reader, 65536).use { bufferedReader ->
                var line = bufferedReader.readLine()
                while (line != null) {
                    // Check interruption every 1000 lines for better performance
                    if (count % 1000 == 0 && Thread.interrupted()) {
                        throw InterruptedException("Interrupted")
                    }

                    // Use new parser
                    val rule = BlocklistParser.parseLine(line)
                    if (rule != null) {
                        when (rule) {
                            is BlocklistRule.PlainDomain -> {
                                count++
                                addHost(build, item, rule.domain)
                            }
                            is BlocklistRule.SuffixDomain -> {
                                count++
                                if (isDeny && rule.important) {
                                    build.important.add(hash(rule.domain, 0))
                                } else {
                                    addHost(build, item, rule.domain, withSubdomains = true)
                                }
                            }
                            is BlocklistRule.WildcardDomain -> {
                                if (isDeny) {
                                    build.patterns.addWildcard(rule.pattern)
                                    wildcardCount++
                                }
                            }
                            is BlocklistRule.RegexPattern -> {
                                if (isDeny) {
                                    build.patterns.addRegex(rule.pattern)
                                    regexCount++
                                }
                            }
                            is BlocklistRule.WhitelistDomain -> {
                                when {
                                    !isDeny -> build.allowWithSubdomains
                                    rule.important -> build.importantAllow
                                    else -> build.listAllow
                                }.add(hash(rule.domain, 0))
                                whitelistCount++
                            }
                            is BlocklistRule.BadFilter -> {
                                // An allowlist's rules are all allows, so there it turns off nothing
                                if (isDeny) {
                                    when (val bad = rule.rule) {
                                        is BlocklistRule.SuffixDomain ->
                                            (if (bad.important) build.badImportant else build.badWithSubdomains).add(hash(bad.domain, 0))
                                        is BlocklistRule.WhitelistDomain ->
                                            (if (bad.important) build.badImportantAllow else build.badListAllow).add(hash(bad.domain, 0))
                                        else -> {}
                                    }
                                    badFilterCount++
                                }
                            }
                        }
                    }
                    line = bufferedReader.readLine()
                }
            }
            Logger.info("${item.title}: Loaded $count domains, $wildcardCount wildcards, $regexCount regex, $whitelistCount whitelisted, $badFilterCount badfilter")
        } catch (e: IOException) {
            Logger.error("${item.title}: Failed to read after $count items", e)
            build.complete = false
        }
    }
}