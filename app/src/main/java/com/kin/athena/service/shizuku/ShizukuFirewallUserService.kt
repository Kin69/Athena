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
class ShizukuFirewallUserService : IShizukuFirewallService.Stub() {

    init {
        stopStaleCopies()
    }

    // One batch at a time: a stop never runs in the middle of an apply
    private val lock = Any()

    private val chain = ChainSync(
        connect = { ConnectivityChain.connect() },
        users = { UserIds.get() },
        dump = { run(listOf("dumpsys", "connectivity", "trafficcontroller"))?.takeIf { it.second == 0 }?.first },
        isDeadObject = { it is DeadObjectException || it.cause is DeadObjectException }
    )

    override fun destroy() {
        Logger.info("ShizukuFirewallUserService: destroy() called")
        System.exit(0)
    }

    override fun sync(denyAppIds: IntArray, releaseAppIds: IntArray, enableChain: Boolean): Bundle = synchronized(lock) {
        val result = chain.sync(denyAppIds, releaseAppIds, enableChain)
        Bundle().apply {
            putIntArray(KEY_USERS, result.users)
            putInt(KEY_CHAIN_BEFORE, result.chainBefore)
            putIntArray(KEY_FAILED_UIDS, result.failed.keys.toIntArray())
            putStringArray(KEY_FAILED_WHY, result.failed.values.toTypedArray())
            putString(KEY_CHAIN_ERROR, result.chainError)
            putString(KEY_ERROR, result.error)
        }
    }

    override fun snapshot(appIds: IntArray, listAll: Boolean): Bundle = synchronized(lock) {
        val result = chain.snapshot(appIds, listAll)
        Bundle().apply {
            putIntArray(KEY_USERS, result.users)
            putInt(KEY_CHAIN, result.chain)
            putIntArray(KEY_UIDS, result.uids)
            putIntArray(KEY_RULES, result.rules)
            putIntArray(KEY_DENIED, result.denied)
            putString(KEY_VERIFY, result.verify)
            putString(KEY_ERROR, result.error)
        }
    }

    override fun setChainEnabled(enabled: Boolean): String? = synchronized(lock) {
        chain.setChainEnabled(enabled)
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
    private val getUidFirewallRule: Method?
) : ChainApi {

    override val hasGetters: Boolean = getFirewallChainEnabled != null && getUidFirewallRule != null

    override fun setUidRule(uid: Int, rule: Int) {
        setUidFirewallRule.invoke(service, FirewallChain.OEM_DENY_3, uid, rule)
    }

    override fun setChainEnabled(enabled: Boolean) {
        setFirewallChainEnabled.invoke(service, FirewallChain.OEM_DENY_3, enabled)
    }

    override fun isChainEnabled(): Boolean =
        getFirewallChainEnabled!!.invoke(service, FirewallChain.OEM_DENY_3) as Boolean

    override fun uidRule(uid: Int): Int = getUidFirewallRule!!.invoke(service, FirewallChain.OEM_DENY_3, uid) as Int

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
                type.methodOrNull("getUidFirewallRule", INT, INT)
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
