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

package com.kin.athena.service.shizuku

import android.content.Context
import android.os.Bundle
import android.os.DeadObjectException
import android.os.IBinder
import android.os.Process
import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import java.io.File
import java.lang.reflect.Method

/**
 * Runs in its own process that Shizuku starts as the shell user (or root), where hidden framework APIs can be called
 * directly. The firewall work is binder calls to ConnectivityService, one AIDL call per batch.
 */
class ShizukuFirewallUserService(private val context: Context?) : IShizukuFirewallService.Stub() {

    // Shizuku servers before 13 call the no-argument constructor: no Context, so no network split
    constructor() : this(null)

    init {
        // Once this service's binder reached Athena: a stale copy dying first would drop that binder in Shizuku's client
        Thread {
            SystemClock.sleep(STALE_DELAY_MS)
            stopStaleCopies()
        }.start()
    }

    // One batch at a time: a stop never runs in the middle of an apply
    private val lock = Any()

    private val chain = ChainSync(
        connect = { ConnectivityChain.connect() },
        users = { UserIds.get() },
        dump = { run(listOf("dumpsys", "connectivity", "trafficcontroller"))?.takeIf { it.second == 0 }?.first },
        isDeadObject = { it is DeadObjectException || it.cause is DeadObjectException }
    )

    // Wi-Fi-only blocks: the split follows the networks itself, between the calls of the app
    private val split = context?.let {
        NetworkSplit(
            it,
            setRule = { c, uid, deny -> synchronized(lock) { chain.setRule(c, uid, deny) } == null },
            setChainEnabled = { c, enabled -> synchronized(lock) { chain.setChainEnabled(c, enabled) } == null }
        )
    }

    @Volatile
    private var wifi = IntArray(0)

    // A new split holds nothing yet: bits on OEM_DENY_3 of an earlier process are released before its first update
    private var firstSync = true

    // Strict Private DNS and its fallback, created by the first watchPrivateDns (needs the Context of Shizuku 13+)
    @Volatile
    private var privateDns: PrivateDnsWatchdog? = null

    override fun destroy() {
        Logger.info("ShizukuFirewallUserService: destroy() called")
        privateDns?.restoreIfRemoved()
        try {
            split?.stop()
        } catch (e: Exception) {
            Logger.error("ShizukuFirewallUserService: network split stop failed: ${e.message}")
        }
        System.exit(0)
    }

    override fun sync(
        denyAppIds: IntArray,
        releaseAppIds: IntArray,
        meteredAppIds: IntArray,
        meteredReleaseAppIds: IntArray,
        wifiAppIds: IntArray,
        enableChain: Boolean
    ): Bundle {
        // Releases, then the split, then denies: an app moving between the split and OEM_DENY_3 ends with the right bit
        val release = if (firstSync && split != null) (releaseAppIds + wifiAppIds).distinct().toIntArray() else releaseAppIds
        firstSync = false
        val released = synchronized(lock) { chain.sync(IntArray(0), release, IntArray(0), meteredReleaseAppIds, false) }
        if (split != null) {
            try {
                val users = UserIds.get()
                split.update(IntArray(wifiAppIds.size * users.size) { FirewallChain.uidOf(users[it % users.size], wifiAppIds[it / users.size]) })
                wifi = wifiAppIds
            } catch (e: Exception) {
                Logger.error("ShizukuFirewallUserService: network split update failed: ${e.message}")
                wifi = IntArray(0)
            }
        }
        val denied = synchronized(lock) { chain.sync(denyAppIds, IntArray(0), meteredAppIds, IntArray(0), enableChain) }
        val result = SyncResult(
            users = denied.users,
            chainBefore = released.chainBefore,
            failed = released.failed + denied.failed,
            chainError = denied.chainError,
            error = denied.error ?: released.error?.takeIf { denyAppIds.isEmpty() || released.failed.isEmpty() },
            meteredFailed = released.meteredFailed + denied.meteredFailed
        )
        return Bundle().apply {
            putIntArray(KEY_USERS, result.users)
            putInt(KEY_CHAIN_BEFORE, result.chainBefore)
            putIntArray(KEY_FAILED_UIDS, result.failed.keys.toIntArray())
            putStringArray(KEY_FAILED_WHY, result.failed.values.toTypedArray())
            putIntArray(KEY_METERED_FAILED_UIDS, result.meteredFailed.keys.toIntArray())
            putStringArray(KEY_METERED_FAILED_WHY, result.meteredFailed.values.toTypedArray())
            putString(KEY_CHAIN_ERROR, result.chainError)
            putString(KEY_ERROR, result.error)
        }
    }

    override fun snapshot(appIds: IntArray, meteredAppIds: IntArray, listAll: Boolean): Bundle {
        val result = synchronized(lock) { chain.snapshot(appIds, meteredAppIds, listAll) }
        val watcher = try {
            split?.describe()
        } catch (e: Exception) {
            null
        }
        return Bundle().apply {
            putIntArray(KEY_USERS, result.users)
            putInt(KEY_CHAIN, result.chain)
            putIntArray(KEY_UIDS, result.uids)
            putIntArray(KEY_RULES, result.rules)
            putIntArray(KEY_DENIED, result.denied)
            putString(KEY_VERIFY, result.verify)
            putString(KEY_ERROR, result.error)
            putIntArray(KEY_METERED_UIDS, result.meteredUids)
            putIntArray(KEY_METERED_RULES, result.meteredRules)
            putString(KEY_METERED_VERIFY, result.meteredVerify)
            putIntArray(KEY_WIFI, wifi)
            putString(KEY_WIFI_WATCHER, watcher)
        }
    }

    override fun setChainEnabled(enabled: Boolean): String? = synchronized(lock) {
        chain.setChainEnabled(enabled)
    }

    override fun watchPrivateDns(packageName: String, host: String?, previousMode: String?, previousHost: String?, writtenMode: String?): String {
        val watchdog = privateDns ?: synchronized(lock) {
            privateDns ?: context?.let { c -> PrivateDnsWatchdog(c) { run(it)?.first } }.also { privateDns = it }
        } ?: return NO_WATCHDOG
        return watchdog.watch(packageName, host, previousMode, previousHost, writtenMode)
    }

    override fun executeCommand(command: String): String {
        return try {
            val parts = command.trim().split(Regex("\\s+"))
            run(parts)?.first?.trim() ?: ""
        } catch (e: Exception) {
            Logger.error("ShizukuFirewallUserService: executeCommand failed: ${e.message}")
            ""
        }
    }

    /**
     * An older copy of this service can outlive the Shizuku server that started it (a Shizuku restart, a system_server
     * restart): no client can reach it any more. It runs as the same user with the same process name, so stop it.
     */
    private fun stopStaleCopies() {
        try {
            val me = Process.myPid()
            val name = File("/proc/self/cmdline").readText().substringBefore('\u0000')
            if (name.isEmpty()) return
            File("/proc").listFiles()?.forEach { dir ->
                val pid = dir.name.toIntOrNull() ?: return@forEach
                if (pid == me) return@forEach
                val other = try {
                    File(dir, "cmdline").readText().substringBefore('\u0000')
                } catch (e: Exception) {
                    return@forEach
                }
                if (other == name) {
                    Logger.warn("[Shizuku] stopping a stale user service pid=$pid")
                    Process.killProcess(pid)
                }
            }
        } catch (e: Exception) {
            Logger.warn("[Shizuku] stale user services not checked: ${e.message}")
        }
    }

    companion object {
        private const val STALE_DELAY_MS = 1_500L
        const val NO_WATCHDOG = "auto:unsupported"

        const val KEY_USERS = "users"
        const val KEY_CHAIN_BEFORE = "chainBefore"
        const val KEY_FAILED_UIDS = "failedUids"
        const val KEY_FAILED_WHY = "failedWhy"
        const val KEY_CHAIN_ERROR = "chainError"
        const val KEY_ERROR = "error"
        const val KEY_CHAIN = "chain"
        const val KEY_UIDS = "uids"
        const val KEY_RULES = "rules"
        const val KEY_DENIED = "denied"
        const val KEY_VERIFY = "verify"
        const val KEY_METERED_FAILED_UIDS = "meteredFailedUids"
        const val KEY_METERED_FAILED_WHY = "meteredFailedWhy"
        const val KEY_METERED_UIDS = "meteredUids"
        const val KEY_METERED_RULES = "meteredRules"
        const val KEY_METERED_VERIFY = "meteredVerify"
        const val KEY_WIFI = "wifi"
        const val KEY_WIFI_WATCHER = "wifiWatcher"

        /**
         * Runs [command] with stdout and stderr in one stream (two separate pipes can deadlock when the one read
         * second fills up). Returns the output and the exit code, null if it could not run.
         */
        fun run(command: List<String>): Pair<String, Int>? {
            return try {
                val process = ProcessBuilder(command).redirectErrorStream(true).start()
                val output = process.inputStream.bufferedReader().use { it.readText() }
                output to process.waitFor()
            } catch (e: Exception) {
                Logger.error("ShizukuFirewallUserService: ${command.firstOrNull()} failed: ${e.message}")
                null
            }
        }
    }
}

/** ConnectivityService through its hidden AIDL interface, looked up by name: no transaction numbers, no SDK checks. */
private class ConnectivityChain(
    private val service: Any,
    private val setUidFirewallRule: Method,
    private val setFirewallChainEnabled: Method,
    private val getFirewallChainEnabled: Method?,
    private val getUidFirewallRule: Method?,
    private val updateMeteredNetworkDenyList: Method?
) : ChainApi {

    override val hasGetters: Boolean = getFirewallChainEnabled != null && getUidFirewallRule != null

    // The metered chains replaced this method in the same Connectivity module update
    override val meteredLegacy: Boolean = updateMeteredNetworkDenyList != null

    override fun setUidRule(chain: Int, uid: Int, rule: Int) {
        setUidFirewallRule.invoke(service, chain, uid, rule)
    }

    override fun setChainEnabled(chain: Int, enabled: Boolean) {
        setFirewallChainEnabled.invoke(service, chain, enabled)
    }

    override fun isChainEnabled(chain: Int): Boolean = getFirewallChainEnabled!!.invoke(service, chain) as Boolean

    override fun uidRule(chain: Int, uid: Int): Int = getUidFirewallRule!!.invoke(service, chain, uid) as Int

    override fun setMeteredDenied(uid: Int, denied: Boolean) {
        if (updateMeteredNetworkDenyList != null) {
            updateMeteredNetworkDenyList.invoke(service, uid, denied)
        } else {
            setUidRule(FirewallChain.METERED_DENY_ADMIN, uid, if (denied) FirewallChain.RULE_DENY else FirewallChain.RULE_DEFAULT)
        }
    }

    companion object {
        private val INT = Int::class.javaPrimitiveType
        private val BOOLEAN = Boolean::class.javaPrimitiveType

        /** A fresh connection: after a system_server restart the old binder is dead. Throws if the API is missing. */
        fun connect(): ConnectivityChain {
            val binder = systemService("connectivity")
            val service = Class.forName("android.net.IConnectivityManager\$Stub")
                .getMethod("asInterface", IBinder::class.java)
                .invoke(null, binder)
                ?: throw IllegalStateException("No connectivity service")
            val type = service.javaClass
            return ConnectivityChain(
                service,
                type.getMethod("setUidFirewallRule", INT, INT, INT),
                type.getMethod("setFirewallChainEnabled", INT, BOOLEAN),
                type.methodOrNull("getFirewallChainEnabled", INT),
                type.methodOrNull("getUidFirewallRule", INT, INT),
                type.methodOrNull("updateMeteredNetworkDenyList", INT, BOOLEAN)
            )
        }

        private fun Class<*>.methodOrNull(name: String, vararg types: Class<*>?): Method? =
            try { getMethod(name, *types) } catch (e: NoSuchMethodException) { null }
    }
}

/** The ids of every user on the device (owner, work profile, clone, private space, ...), cached for 30 s. */
private object UserIds {
    private var cached: IntArray? = null
    private var cachedAt = 0L

    @Synchronized
    fun get(): IntArray {
        val now = SystemClock.elapsedRealtime()
        cached?.takeIf { now - cachedAt < CACHE_MS }?.let { return it }
        val ids = fromUserManager() ?: fromShell() ?: intArrayOf(0)
        cached = ids
        cachedAt = now
        return ids
    }

    private fun fromUserManager(): IntArray? = try {
        val service = Class.forName("android.os.IUserManager\$Stub")
            .getMethod("asInterface", IBinder::class.java)
            .invoke(null, systemService("user"))
            ?: throw IllegalStateException("No user service")
        // getUsers(excludeDying) up to Q, getUsers(excludePartial, excludeDying, excludePreCreated) from R
        val method = service.javaClass.methods.first { m ->
            m.name == "getUsers" && m.parameterTypes.isNotEmpty() && m.parameterTypes.all { it == Boolean::class.javaPrimitiveType }
        }
        val users = method.invoke(service, *Array(method.parameterTypes.size) { true }) as List<*>
        users.mapNotNull { user -> user?.javaClass?.getField("id")?.getInt(user) }.distinct().sorted().toIntArray()
            .takeIf { it.isNotEmpty() }
    } catch (e: Throwable) {
        Logger.warn("[Shizuku] Users not readable from the user service, trying pm: $e")
        null
    }

    private fun fromShell(): IntArray? =
        ShizukuFirewallUserService.run(listOf("pm", "list", "users"))?.first?.let { UserListOutput.parse(it) }
            ?.takeIf { it.isNotEmpty() }

    private const val CACHE_MS = 30_000L
}

private fun systemService(name: String): IBinder =
    Class.forName("android.os.ServiceManager").getMethod("getService", String::class.java).invoke(null, name) as? IBinder
        ?: throw IllegalStateException("No $name service")
