/*
 * Copyright (C) 2025-2026 Vexzure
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

package com.kin.athena.service.root.dns

import android.content.Context
import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.RootShell
import com.kin.athena.core.utils.constants.AppConstants
import com.kin.athena.core.utils.isFailure
import com.kin.athena.presentation.screens.settings.subSettings.dns.root.HostsManager
import com.kin.athena.service.root.RootRules
import com.kin.athena.service.root.Table
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Root mode's DNS filter: libdnsfilter.so (cpp/dnsfilter/dnsfilter.c) under su, and the raw table rule that queues the
 * device's own DNS queries to it. It blocks the listed names and their subdomains as VPN mode does, which the hosts
 * file can't; the hosts file stays for encrypted DNS. It fails open: with no program on the queue the kernel lets every
 * query through, so a missing, crashed or refused filter never stops DNS or the firewall.
 */
@Singleton
class RootDnsFilter @Inject constructor(@ApplicationContext private val context: Context) {

    private val path = context.applicationInfo.nativeLibraryDir + "/libdnsfilter.so"
    // True while $p is our program
    private val own = "case \"\$(tr '\\000' ' ' < /proc/\$p/cmdline 2>/dev/null)\" in *${context.packageName}*/libdnsfilter.so*) true;; *) false;; esac"
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Mutex()
    private var process: Process? = null
    private var wanted = false
    private var attempts = 0
    // SystemClock.elapsedRealtime() of the program's last STATS line, see watch()
    @Volatile
    private var answeredAt = 0L

    // True while the program reads the queue and the rule sends the queries to it: subdomains are blocked
    private val _active = MutableStateFlow(false)
    val active: StateFlow<Boolean> = _active.asStateFlow()

    /** Starts the filter with the rules HostsManager wrote, or makes it read them again; stops it when there are none. Never throws. */
    suspend fun apply() = lock.withLock {
        try {
            if (!RootShell.run("[ -s $RULES ]").isSuccess) {
                Logger.debug { "[RootDns] No rules, filter off" }
                stopLocked()
                return@withLock
            }
            wanted = true
            if (process?.let { isRunning(it) } == true) {
                RootShell.run("p=\$(cat $PID 2>/dev/null); [ -n \"\$p\" ] && $own && kill -HUP \$p; true")
            } else {
                attempts = 0
                if (!launch()) {
                    removeRules()
                    _active.value = false
                    return@withLock
                }
            }
            _active.value = ensureRules()
            if (_active.value) flushResolverCache()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Logger.error("RootDnsFilter: not applied: ${e.message}", e)
        }
    }

    /** Removes the rule, ends the program and deletes the rules. False if the rule is still in the kernel. */
    suspend fun stop(): Boolean = lock.withLock { stopLocked() }

    private suspend fun stopLocked(): Boolean {
        wanted = false
        _active.value = false
        // The rule first: queries then never wait for a program that is going away
        val removed = removeRules()
        process?.destroy()
        process = null
        if (!RootShell.access.value.isFailure()) {
            killOwn()
            RootShell.run("rm -f $RULES")
        }
        if (!removed) Logger.warn("RootDnsFilter: the raw table rule could not be removed")
        return removed
    }

    // Starts the program and waits until it reads the queue. Under the lock.
    private suspend fun launch(): Boolean {
        killOwn()
        val started = CompletableDeferred<Boolean>()
        val helper = try {
            // Out of Athena's cgroup, as the root watcher: KernelSU and APatch run su inside it, and Android freezes a
            // cached app's cgroup, which would hold every DNS query of the device
            ProcessBuilder(
                "su", "-c", "echo \$\$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null; " +
                    "[ -w /acct/cgroup.procs ] && echo \$\$ > /acct/cgroup.procs 2>/dev/null; " +
                    "exec $path -queue $QUEUE -rules $RULES -pidfile $PID"
            ).redirectErrorStream(true).start()
        } catch (e: IOException) {
            Logger.error("RootDnsFilter: not started: ${e.message}")
            return false
        }
        process = helper
        scope.launch { read(helper, started) }
        if (withTimeoutOrNull(START_TIMEOUT_MS) { started.await() } == true) {
            scope.launch { watch(helper) }
            return true
        }
        Logger.warn("RootDnsFilter: the filter did not start, DNS is not filtered for subdomains")
        process = null
        helper.destroy()
        killOwn()
        return false
    }

    private suspend fun read(helper: Process, started: CompletableDeferred<Boolean>) {
        try {
            helper.inputStream.bufferedReader().forEachLine { line ->
                when {
                    line.startsWith("READY") -> {
                        Logger.info("RootDnsFilter: running, $line")
                        started.complete(true)
                    }
                    line.startsWith("STATS") -> {
                        answeredAt = SystemClock.elapsedRealtime()
                        Logger.debug { "[RootDns] $line" }
                    }
                    line.startsWith("ERR") -> Logger.warn("RootDnsFilter: $line")
                    else -> Logger.debug { "[RootDns] $line" }
                }
            }
        } catch (ignored: IOException) {
        }
        started.complete(false)
        val retry = lock.withLock {
            if (process !== helper) return
            process = null
            _active.value = false
            wanted && attempts++ < MAX_ATTEMPTS
        }
        // Meanwhile the rule lets every query through
        if (retry) delay(RETRY_DELAY_MS * attempts)
        lock.withLock {
            if (!wanted || process != null) return@withLock
            if (retry && launch()) {
                _active.value = ensureRules()
                // What was looked up while it was gone
                if (_active.value) flushResolverCache()
            } else {
                Logger.warn("RootDnsFilter: the filter ended, DNS is not filtered for subdomains")
                removeRules()
            }
        }
    }

    /**
     * A program that stopped reading (stopped, or stuck) would hold the device's DNS queries, as the kernel has no time
     * limit for them: it must answer SIGUSR1 in time, or it is killed and the queries pass without it.
     */
    private suspend fun watch(helper: Process) {
        while (true) {
            delay(WATCH_INTERVAL_MS)
            if (process !== helper || !isRunning(helper)) return
            val askedAt = SystemClock.elapsedRealtime()
            RootShell.run("p=\$(cat $PID 2>/dev/null); [ -n \"\$p\" ] && $own && kill -USR1 \$p; true")
            delay(WATCH_ANSWER_MS)
            if (process !== helper) return
            if (answeredAt < askedAt) {
                Logger.warn("RootDnsFilter: the filter does not answer, killed so DNS goes on without it")
                RootShell.run("p=\$(cat $PID 2>/dev/null); [ -n \"\$p\" ] && $own && kill -9 \$p; true")
                return
            }
            // Working again: a later end gets its restarts too
            lock.withLock { if (process === helper) attempts = 0 }
        }
    }

    /**
     * The resolver answers names it looked up before from its cache, without a query the filter could see, until their
     * TTL ends. IDnsResolver.flushNetworkCache (transaction 11 of the frozen AIDL, Android 11+) empties each network's
     * cache, so newly listed subdomains are blocked at once; on older versions the call does nothing.
     */
    private suspend fun flushResolverCache() {
        RootShell.run(
            "for n in \$(dumpsys dnsresolver 2>/dev/null | sed -n 's/^NetId: \\([0-9]*\\).*/\\1/p'); do " +
                "service call dnsresolver $FLUSH_NETWORK_CACHE i32 \$n >/dev/null 2>&1; done; true"
        )
    }

    // The rule in both families; IPv4 decides, a kernel without the IPv6 raw table only leaves IPv6 unfiltered
    private suspend fun ensureRules(): Boolean {
        val rules = RootRules.dnsRules(QUEUE)
        var tables = readRaw() ?: return false
        repeat(ATTEMPTS) {
            val ok4 = RootRules.dnsMatches(rules, tables.first)
            val ok6 = RootRules.dnsMatches(rules, tables.second)
            if (ok4 && ok6) return true
            if (!ok4) restore("iptables-restore", RootRules.dnsApply(rules, tables.first))
            if (!ok6) restore("ip6tables-restore", RootRules.dnsApply(rules, tables.second))
            tables = readRaw() ?: return false
        }
        val ok4 = RootRules.dnsMatches(rules, tables.first)
        Logger.warn("RootDnsFilter: raw table rule v4=$ok4 v6=${RootRules.dnsMatches(rules, tables.second)}")
        return ok4
    }

    private suspend fun removeRules(): Boolean {
        var tables = readRaw() ?: return false
        repeat(ATTEMPTS) {
            if (RootRules.dnsClean(tables.first) && RootRules.dnsClean(tables.second)) return true
            RootRules.dnsRemoval(tables.first)?.let { restore("iptables-restore", it) }
            RootRules.dnsRemoval(tables.second)?.let { restore("ip6tables-restore", it) }
            tables = readRaw() ?: return false
        }
        return RootRules.dnsClean(tables.first) && RootRules.dnsClean(tables.second)
    }

    private suspend fun readRaw(): Pair<Table, Table>? {
        val result = RootShell.run(
            "echo @r4; /system/bin/iptables-save -t raw 2>/dev/null; echo @r6; /system/bin/ip6tables-save -t raw 2>/dev/null; true"
        )
        if (!result.isSuccess) return null
        val text = result.stdout()
        return Table(text.substringAfter("@r4").substringBefore("@r6")) to Table(text.substringAfter("@r6"))
    }

    private suspend fun restore(tool: String, payload: String) {
        val result = RootShell.run("/system/bin/$tool --noflush -w <<'ATHENA_RULES'\n${payload}ATHENA_RULES")
        if (!result.isSuccess) Logger.warn("RootDnsFilter: $tool exit ${result.exitCode}: ${result.stderr().take(400)}")
    }

    // Only our own program: the pid file can be from an earlier boot
    private suspend fun killOwn() {
        RootShell.run(
            "p=\$(cat $PID 2>/dev/null); [ -n \"\$p\" ] && $own && { kill \$p; for i in 1 2 3 4 5 6 7 8 9 10; do " +
                "[ -d /proc/\$p ] || break; sleep 0.1; done; kill -9 \$p 2>/dev/null; }; rm -f $PID; true"
        )
    }

    private fun isRunning(process: Process) = try {
        process.exitValue()
        false
    } catch (e: IllegalThreadStateException) {
        true
    }

    private companion object {
        const val QUEUE = AppConstants.NetworkConstants.DNS_QUEUE_NUM
        const val RULES = HostsManager.RULES
        const val PID = "${HostsManager.DIR}/dnsfilter.pid"
        const val START_TIMEOUT_MS = 5000L
        const val FLUSH_NETWORK_CACHE = 11
        const val WATCH_INTERVAL_MS = 30_000L
        const val WATCH_ANSWER_MS = 3000L
        const val RETRY_DELAY_MS = 1000L
        const val MAX_ATTEMPTS = 3
        const val ATTEMPTS = 3
    }
}
