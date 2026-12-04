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

/**
 * Android's OEM_DENY_3 firewall chain as the Shizuku user service sees it. One deny bit per uid, on every network;
 * the bits and the chain's on/off state live in kernel maps that only a reboot or a system_server restart clears.
 */
object FirewallChain {
    /** ConnectivityManager.FIREWALL_CHAIN_OEM_DENY_3, the chain `cmd connectivity set-chain3-enabled` switches */
    const val OEM_DENY_3 = 9

    /** ConnectivityManager.FIREWALL_RULE_*: DEFAULT removes the uid's bit on a deny chain */
    const val RULE_DEFAULT = 0
    const val RULE_ALLOW = 1
    const val RULE_DENY = 2

    /** A rule or chain state that could not be read */
    const val UNKNOWN = -1

    /** UserHandle.PER_USER_RANGE: uid = userId * PER_USER_RANGE + appId */
    const val PER_USER_RANGE = 100_000

    /** Process.FIRST_APPLICATION_UID: the BPF program always lets smaller app ids through */
    const val FIRST_APPLICATION_UID = 10_000

    fun appIdOf(uid: Int): Int = uid % PER_USER_RANGE

    fun uidOf(userId: Int, appId: Int): Int = userId * PER_USER_RANGE + appId

    /**
     * True if [error] says the uid had no bit to clear, which is the goal of a release. Android 14+ and newer
     * Connectivity modules: "sUidOwnerMap does not have entry for uid: N"; the Android 13 native path: "Unable to set
     * uid rule: No such file or directory"; both carry errno ENOENT (2).
     */
    fun isNoEntry(error: String?): Boolean {
        if (error == null) return false
        return error.contains("does not have entry", ignoreCase = true) ||
            error.contains("No such file or directory", ignoreCase = true) ||
            error.contains("(code 2)")
    }
}

/** One connection to ConnectivityService, in the user service. Every call throws what the binder call threw. */
interface ChainApi {
    /** False on an Android 13 Connectivity module without getFirewallChainEnabled / getUidFirewallRule */
    val hasGetters: Boolean
    fun setUidRule(uid: Int, rule: Int)
    fun setChainEnabled(enabled: Boolean)
    /** Only when [hasGetters] */
    fun isChainEnabled(): Boolean
    /** Only when [hasGetters]: RULE_DENY or RULE_ALLOW, never RULE_DEFAULT */
    fun uidRule(uid: Int): Int
}

/** What [ChainSync.sync] did. [failed]: uid -> error, for writes that did not reach their goal. */
data class SyncResult(
    val users: IntArray,
    val chainBefore: Int,
    val failed: Map<Int, String>,
    val chainError: String?,
    val error: String?
)

/**
 * The chain as read back. [rules] has one entry per [uids] entry (RULE_DENY, RULE_ALLOW or UNKNOWN). [denied]: every
 * uid with a bit on the chain, of any app, when the full list was asked for and could be read, else null.
 */
data class ChainSnapshot(
    val users: IntArray,
    val chain: Int,
    val uids: IntArray,
    val rules: IntArray,
    val denied: IntArray?,
    val verify: String,
    val error: String?
) {
    fun ruleOf(uid: Int): Int {
        val i = uids.indexOf(uid)
        return if (i < 0) FirewallChain.UNKNOWN else rules[i]
    }

    companion object {
        const val VERIFY_GETTERS = "getters"
        const val VERIFY_DUMPSYS = "dumpsys"
        const val VERIFY_NONE = "none"
    }
}

/**
 * The work of the user service, without the binder plumbing: denies, releases and reads back app ids in every user.
 * [connect] opens a ConnectivityService connection (throws if the hidden API is missing), [users] lists the user ids,
 * [dump] returns `dumpsys connectivity trafficcontroller` (null if it failed) and [isDeadObject] tells a dead
 * ConnectivityService binder (system_server restarted) apart from other errors. Not thread safe: the caller serializes.
 */
class ChainSync(
    private val connect: () -> ChainApi,
    private val users: () -> IntArray,
    private val dump: () -> String?,
    private val isDeadObject: (Throwable) -> Boolean
) {
    private var api: ChainApi? = null

    /** Runs [block] on the connection, connecting again once if ConnectivityService was restarted under it. */
    private fun <T> call(block: (ChainApi) -> T): T {
        val current = api ?: connect().also { api = it }
        return try {
            block(current)
        } catch (e: Throwable) {
            if (!isDeadObject(e)) throw e
            api = null
            block(connect().also { api = it })
        }
    }

    /**
     * Denies [denyAppIds] and releases [releaseAppIds] in every user, then with [enableChain] turns the chain on (on
     * Android 14+ that also closes the open sockets of every denied uid). A release of a uid without a bit is a success.
     */
    fun sync(denyAppIds: IntArray, releaseAppIds: IntArray, enableChain: Boolean): SyncResult {
        val userIds = users()
        val failed = LinkedHashMap<Int, String>()
        val chainBefore: Int
        try {
            chainBefore = readChain()
        } catch (e: Throwable) {
            return SyncResult(userIds, FirewallChain.UNKNOWN, emptyMap(), null, describe(e))
        }
        val getters = try { call { it.hasGetters } } catch (e: Throwable) { false }
        for (appId in denyAppIds) {
            for (userId in userIds) {
                val uid = FirewallChain.uidOf(userId, appId)
                try {
                    call { it.setUidRule(uid, FirewallChain.RULE_DENY) }
                } catch (e: Throwable) {
                    failed[uid] = describe(e)
                }
            }
        }
        for (appId in releaseAppIds) {
            for (userId in userIds) {
                val uid = FirewallChain.uidOf(userId, appId)
                // Android refuses to clear a uid without a bit: only clear the ones that have one, when it can tell
                if (getters) {
                    val rule = try { call { it.uidRule(uid) } } catch (e: Throwable) { FirewallChain.UNKNOWN }
                    if (rule == FirewallChain.RULE_ALLOW) continue
                }
                try {
                    call { it.setUidRule(uid, FirewallChain.RULE_DEFAULT) }
                } catch (e: Throwable) {
                    val why = describe(e)
                    if (!FirewallChain.isNoEntry(why)) failed[uid] = why
                }
            }
        }
        val chainError = if (!enableChain) null else try {
            call { it.setChainEnabled(true) }
            null
        } catch (e: Throwable) {
            describe(e)
        }
        val error = if (failed.isNotEmpty() && failed.size == (denyAppIds.size + releaseAppIds.size) * userIds.size) {
            failed.values.first()
        } else null
        return SyncResult(userIds, chainBefore, failed, chainError, error)
    }

    /** Releases nothing and writes nothing: reads the chain and the rule of [appIds] in every user. */
    fun snapshot(appIds: IntArray, listAll: Boolean): ChainSnapshot {
        val userIds = users()
        val uids = IntArray(appIds.size * userIds.size)
        var i = 0
        for (appId in appIds) for (userId in userIds) uids[i++] = FirewallChain.uidOf(userId, appId)
        val rules = IntArray(uids.size) { FirewallChain.UNKNOWN }
        val getters = try { call { it.hasGetters } } catch (e: Throwable) { false }
        if (getters) {
            var chain = FirewallChain.UNKNOWN
            var error: String? = null
            try {
                chain = if (call { it.isChainEnabled() }) 1 else 0
                uids.forEachIndexed { j, uid ->
                    rules[j] = try {
                        if (call { it.uidRule(uid) } == FirewallChain.RULE_DENY) FirewallChain.RULE_DENY else FirewallChain.RULE_ALLOW
                    } catch (e: Throwable) {
                        FirewallChain.UNKNOWN
                    }
                }
            } catch (e: Throwable) {
                error = describe(e)
            }
            if (error == null) {
                val denied = if (listAll) TrafficControllerDump.parse(dump())?.denied else null
                return ChainSnapshot(userIds, chain, uids, rules, denied, ChainSnapshot.VERIFY_GETTERS, null)
            }
        }
        val parsed = TrafficControllerDump.parse(dump())
            ?: return ChainSnapshot(userIds, FirewallChain.UNKNOWN, uids, rules, null, ChainSnapshot.VERIFY_NONE, null)
        uids.forEachIndexed { j, uid ->
            rules[j] = if (uid in parsed.deniedSet) FirewallChain.RULE_DENY else FirewallChain.RULE_ALLOW
        }
        return ChainSnapshot(
            userIds, if (parsed.chainOn) 1 else 0, uids, rules, if (listAll) parsed.denied else null,
            ChainSnapshot.VERIFY_DUMPSYS, null
        )
    }

    /** Turns the chain on or off. Null on success, else the error. */
    fun setChainEnabled(enabled: Boolean): String? = try {
        call { it.setChainEnabled(enabled) }
        null
    } catch (e: Throwable) {
        describe(e)
    }

    /** 1 or 0, or UNKNOWN when neither the getter nor the dump tells */
    private fun readChain(): Int {
        val getters = call { it.hasGetters }
        if (getters) {
            try {
                return if (call { it.isChainEnabled() }) 1 else 0
            } catch (e: Throwable) {
                if (isDeadObject(e)) throw e
            }
        }
        val parsed = TrafficControllerDump.parse(dump()) ?: return FirewallChain.UNKNOWN
        return if (parsed.chainOn) 1 else 0
    }

    private fun describe(e: Throwable): String {
        var cause: Throwable = e
        // Reflection wraps what the binder call threw
        while (cause.javaClass.name == "java.lang.reflect.InvocationTargetException" && cause.cause != null) {
            cause = cause.cause!!
        }
        return "${cause.javaClass.name}: ${cause.message}"
    }
}

/** `dumpsys connectivity trafficcontroller`, the BPF maps as text (Android 13 native and newer Java formats). */
object TrafficControllerDump {
    private const val DENY_TOKEN = "OEM_DENY_3_MATCH"
    private val UID_LINE = Regex("""^\s*(\d+)\s+(.+)$""")

    class Parsed(val chainOn: Boolean, val denied: IntArray) {
        val deniedSet: Set<Int> = denied.toHashSet()
    }

    /**
     * The chain's state from the "ownerMatch configuration" line, and every uid in the uid owner map whose tokens
     * include OEM_DENY_3_MATCH. Null if the text has no configuration line.
     */
    fun parse(text: String?): Parsed? {
        if (text == null) return null
        var chainOn: Boolean? = null
        val denied = ArrayList<Int>()
        var inOwnerMap = false
        for (line in text.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.contains("ownerMatch configuration")) {
                // "current ownerMatch configuration: 6688 RESTRICTED_MATCH OEM_DENY_1_MATCH OEM_DENY_3_MATCH ..."
                chainOn = trimmed.substringAfter(':').split(Regex("\\s+")).contains(DENY_TOKEN)
                continue
            }
            if (trimmed.endsWith(":")) {
                inOwnerMap = trimmed.contains("UidOwnerMap", ignoreCase = true)
                continue
            }
            if (!inOwnerMap) continue
            val match = UID_LINE.matchEntire(line) ?: continue
            val tokens = match.groupValues[2].split(Regex("\\s+"))
            if (DENY_TOKEN in tokens) match.groupValues[1].toIntOrNull()?.let { denied += it }
        }
        return chainOn?.let { Parsed(it, denied.sorted().distinct().toIntArray()) }
    }
}

/** User ids from `pm list users`: "UserInfo{0:Owner:c13} running" */
object UserListOutput {
    private val USER = Regex("""UserInfo\{(\d+):""")

    fun parse(text: String): IntArray =
        USER.findAll(text).mapNotNull { it.groupValues[1].toIntOrNull() }.distinct().sorted().toList().toIntArray()
}
