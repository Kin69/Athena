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

    /** ConnectivityManager.FIREWALL_CHAIN_METERED_DENY_ADMIN: blocks a uid on metered networks only, no on/off switch */
    const val METERED_DENY_ADMIN = 12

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
    /** True on a Connectivity module older than the metered chains: updateMeteredNetworkDenyList instead of chain 12 */
    val meteredLegacy: Boolean
    fun setUidRule(chain: Int, uid: Int, rule: Int)
    fun setChainEnabled(chain: Int, enabled: Boolean)
    /** Only when [hasGetters] */
    fun isChainEnabled(chain: Int): Boolean
    /** Only when [hasGetters]: RULE_DENY or RULE_ALLOW, never RULE_DEFAULT */
    fun uidRule(chain: Int, uid: Int): Int
    fun setMeteredDenied(uid: Int, denied: Boolean)
}

/** What [ChainSync.sync] did. [failed]: uid -> error, for writes that did not reach their goal. */
data class SyncResult(
    val users: IntArray,
    val chainBefore: Int,
    val failed: Map<Int, String>,
    val chainError: String?,
    val error: String?,
    val meteredFailed: Map<Int, String> = emptyMap()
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
    val error: String?,
    val meteredUids: IntArray = IntArray(0),
    val meteredRules: IntArray = IntArray(0),
    val meteredVerify: String = VERIFY_NONE,
    /** The Wi-Fi-only app ids the user service's network split holds, and its describe() */
    val wifi: IntArray = IntArray(0),
    val wifiWatcher: String? = null
) {
    fun ruleOf(uid: Int): Int {
        val i = uids.indexOf(uid)
        return if (i < 0) FirewallChain.UNKNOWN else rules[i]
    }

    fun meteredRuleOf(uid: Int): Int {
        val i = meteredUids.indexOf(uid)
        return if (i < 0) FirewallChain.UNKNOWN else meteredRules[i]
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
     * Denies [denyAppIds] and releases [releaseAppIds] on OEM_DENY_3, and the same for [meteredAppIds] and
     * [meteredReleaseAppIds] on the metered deny, in every user. Then with [enableChain] turns OEM_DENY_3 on (on
     * Android 14+ that also closes the open sockets of every denied uid). A release of a uid without a bit is a success.
     */
    fun sync(
        denyAppIds: IntArray,
        releaseAppIds: IntArray,
        meteredAppIds: IntArray,
        meteredReleaseAppIds: IntArray,
        enableChain: Boolean
    ): SyncResult {
        val userIds = users()
        val failed = LinkedHashMap<Int, String>()
        val meteredFailed = LinkedHashMap<Int, String>()
        val chainBefore: Int
        try {
            chainBefore = readChain()
        } catch (e: Throwable) {
            return SyncResult(userIds, FirewallChain.UNKNOWN, emptyMap(), null, describe(e))
        }
        val getters = try { call { it.hasGetters } } catch (e: Throwable) { false }
        val legacy = try { call { it.meteredLegacy } } catch (e: Throwable) { false }
        forEachUid(denyAppIds, userIds) { uid ->
            write(failed, uid, release = false) { it.setUidRule(FirewallChain.OEM_DENY_3, uid, FirewallChain.RULE_DENY) }
        }
        forEachUid(releaseAppIds, userIds) { uid ->
            // Android refuses to clear a uid without a bit: only clear the ones that have one, when it can tell
            if (getters && ruleOrUnknown(FirewallChain.OEM_DENY_3, uid) == FirewallChain.RULE_ALLOW) return@forEachUid
            write(failed, uid, release = true) { it.setUidRule(FirewallChain.OEM_DENY_3, uid, FirewallChain.RULE_DEFAULT) }
        }
        forEachUid(meteredAppIds, userIds) { uid ->
            write(meteredFailed, uid, release = false) { it.setMeteredDenied(uid, true) }
        }
        forEachUid(meteredReleaseAppIds, userIds) { uid ->
            if (getters && !legacy && ruleOrUnknown(FirewallChain.METERED_DENY_ADMIN, uid) == FirewallChain.RULE_ALLOW) return@forEachUid
            write(meteredFailed, uid, release = true) { it.setMeteredDenied(uid, false) }
        }
        val chainError = if (!enableChain) null else try {
            call { it.setChainEnabled(FirewallChain.OEM_DENY_3, true) }
            null
        } catch (e: Throwable) {
            describe(e)
        }
        val error = if (failed.isNotEmpty() && failed.size == (denyAppIds.size + releaseAppIds.size) * userIds.size) {
            failed.values.first()
        } else null
        return SyncResult(userIds, chainBefore, failed, chainError, error, meteredFailed)
    }

    /** Writes nothing: reads OEM_DENY_3 and the rule of [appIds], and the metered deny of [meteredAppIds], in every user. */
    fun snapshot(appIds: IntArray, meteredAppIds: IntArray, listAll: Boolean): ChainSnapshot {
        val userIds = users()
        val uids = uidsOf(appIds, userIds)
        val meteredUids = uidsOf(meteredAppIds, userIds)
        val rules = IntArray(uids.size) { FirewallChain.UNKNOWN }
        val meteredRules = IntArray(meteredUids.size) { FirewallChain.UNKNOWN }
        val getters = try { call { it.hasGetters } } catch (e: Throwable) { false }
        val legacy = try { call { it.meteredLegacy } } catch (e: Throwable) { true }
        var parsed: TrafficControllerDump.Parsed? = null
        var dumped = false
        fun parsed(): TrafficControllerDump.Parsed? {
            if (!dumped) {
                parsed = TrafficControllerDump.parse(dump())
                dumped = true
            }
            return parsed
        }

        var meteredVerify = ChainSnapshot.VERIFY_NONE
        if (meteredUids.isNotEmpty()) {
            if (getters && !legacy) {
                meteredUids.forEachIndexed { j, uid -> meteredRules[j] = denyOrAllow(FirewallChain.METERED_DENY_ADMIN, uid) }
                meteredVerify = ChainSnapshot.VERIFY_GETTERS
            } else {
                parsed()?.let { dump ->
                    val denied = if (legacy) dump.penaltyBox else dump.penaltyBoxAdmin
                    meteredUids.forEachIndexed { j, uid ->
                        meteredRules[j] = if (uid in denied) FirewallChain.RULE_DENY else FirewallChain.RULE_ALLOW
                    }
                    meteredVerify = ChainSnapshot.VERIFY_DUMPSYS
                }
            }
        }

        if (getters) {
            var chain = FirewallChain.UNKNOWN
            var error: String? = null
            try {
                chain = if (call { it.isChainEnabled(FirewallChain.OEM_DENY_3) }) 1 else 0
                uids.forEachIndexed { j, uid -> rules[j] = denyOrAllow(FirewallChain.OEM_DENY_3, uid) }
            } catch (e: Throwable) {
                error = describe(e)
            }
            if (error == null) {
                val denied = if (listAll) parsed()?.denied else null
                return ChainSnapshot(
                    userIds, chain, uids, rules, denied, ChainSnapshot.VERIFY_GETTERS, null,
                    meteredUids, meteredRules, meteredVerify
                )
            }
        }
        val dump = parsed() ?: return ChainSnapshot(
            userIds, FirewallChain.UNKNOWN, uids, rules, null, ChainSnapshot.VERIFY_NONE, null,
            meteredUids, meteredRules, meteredVerify
        )
        uids.forEachIndexed { j, uid ->
            rules[j] = if (uid in dump.deniedSet) FirewallChain.RULE_DENY else FirewallChain.RULE_ALLOW
        }
        return ChainSnapshot(
            userIds, if (dump.chainOn) 1 else 0, uids, rules, if (listAll) dump.denied else null,
            ChainSnapshot.VERIFY_DUMPSYS, null, meteredUids, meteredRules, meteredVerify
        )
    }

    /** Turns OEM_DENY_3 on or off. Null on success, else the error. */
    fun setChainEnabled(enabled: Boolean): String? = setChainEnabled(FirewallChain.OEM_DENY_3, enabled)

    fun setChainEnabled(chain: Int, enabled: Boolean): String? = try {
        call { it.setChainEnabled(chain, enabled) }
        null
    } catch (e: Throwable) {
        describe(e)
    }

    /** One uid's rule on [chain]: deny, or DEFAULT. Null on success, else the error; a release of a uid without a bit is a success. */
    fun setRule(chain: Int, uid: Int, deny: Boolean): String? = try {
        call { it.setUidRule(chain, uid, if (deny) FirewallChain.RULE_DENY else FirewallChain.RULE_DEFAULT) }
        null
    } catch (e: Throwable) {
        describe(e).takeUnless { !deny && FirewallChain.isNoEntry(it) }
    }

    private inline fun forEachUid(appIds: IntArray, userIds: IntArray, block: (Int) -> Unit) {
        for (appId in appIds) for (userId in userIds) block(FirewallChain.uidOf(userId, appId))
    }

    private fun uidsOf(appIds: IntArray, userIds: IntArray): IntArray {
        val uids = IntArray(appIds.size * userIds.size)
        var i = 0
        forEachUid(appIds, userIds) { uids[i++] = it }
        return uids
    }

    private fun write(failed: MutableMap<Int, String>, uid: Int, release: Boolean, block: (ChainApi) -> Unit) {
        try {
            call(block)
        } catch (e: Throwable) {
            val why = describe(e)
            if (!release || !FirewallChain.isNoEntry(why)) failed[uid] = why
        }
    }

    private fun ruleOrUnknown(chain: Int, uid: Int): Int =
        try { call { it.uidRule(chain, uid) } } catch (e: Throwable) { FirewallChain.UNKNOWN }

    private fun denyOrAllow(chain: Int, uid: Int): Int = when (ruleOrUnknown(chain, uid)) {
        FirewallChain.UNKNOWN -> FirewallChain.UNKNOWN
        FirewallChain.RULE_DENY -> FirewallChain.RULE_DENY
        else -> FirewallChain.RULE_ALLOW
    }

    /** 1 or 0, or UNKNOWN when neither the getter nor the dump tells */
    private fun readChain(): Int {
        val getters = call { it.hasGetters }
        if (getters) {
            try {
                return if (call { it.isChainEnabled(FirewallChain.OEM_DENY_3) }) 1 else 0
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
    // The metered deny: updateMeteredNetworkDenyList on old modules, chain 12 on newer ones
    private const val PENALTY_BOX_TOKEN = "PENALTY_BOX_MATCH"
    private const val PENALTY_BOX_ADMIN_TOKEN = "PENALTY_BOX_ADMIN_MATCH"
    private val UID_LINE = Regex("""^\s*(\d+)\s+(.+)$""")

    class Parsed(val chainOn: Boolean, val denied: IntArray, val penaltyBox: Set<Int>, val penaltyBoxAdmin: Set<Int>) {
        val deniedSet: Set<Int> = denied.toHashSet()
    }

    /**
     * The chain's state from the "ownerMatch configuration" line, and every uid in the uid owner map whose tokens
     * include OEM_DENY_3_MATCH (and the metered deny tokens). Null if the text has no configuration line.
     */
    fun parse(text: String?): Parsed? {
        if (text == null) return null
        var chainOn: Boolean? = null
        val denied = ArrayList<Int>()
        val penaltyBox = HashSet<Int>()
        val penaltyBoxAdmin = HashSet<Int>()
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
            val uid = match.groupValues[1].toIntOrNull() ?: continue
            val tokens = match.groupValues[2].split(Regex("\\s+"))
            if (DENY_TOKEN in tokens) denied += uid
            if (PENALTY_BOX_TOKEN in tokens) penaltyBox += uid
            if (PENALTY_BOX_ADMIN_TOKEN in tokens) penaltyBoxAdmin += uid
        }
        return chainOn?.let { Parsed(it, denied.sorted().distinct().toIntArray(), penaltyBox, penaltyBoxAdmin) }
    }
}

/** User ids from `pm list users`: "UserInfo{0:Owner:c13} running" */
object UserListOutput {
    private val USER = Regex("""UserInfo\{(\d+):""")

    fun parse(text: String): IntArray =
        USER.findAll(text).mapNotNull { it.groupValues[1].toIntOrNull() }.distinct().sorted().toList().toIntArray()
}
