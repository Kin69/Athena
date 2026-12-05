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

import com.kin.athena.domain.model.AccessRow

/** How far an app's block reached the kernel in Shizuku mode. */
enum class AppEnforcement {
    /** Read back as denied in every user */
    ENFORCED,
    /** Written without an error, but this Android can't read it back */
    UNVERIFIED,
    /** The write failed, or it read back as allowed */
    FAILED,
    /** Never denied: a system uid (Android lets them through) or the Shizuku app (it would cut Shizuku's own adb link) */
    NOT_BLOCKABLE
}

/** Which networks an app is blocked on: ALL on OEM_DENY_3, MOBILE with the metered deny, WIFI by the network split */
enum class BlockKind { ALL, MOBILE, WIFI }

data class AppStatus(val enforcement: AppEnforcement, val detail: String? = null, val kind: BlockKind? = null)

/** One reconcile's outcome. */
data class ShizukuEnforcement(
    val overall: Overall,
    val apps: Map<String, AppStatus>,
    val chain: Int,
    val verify: String,
    /** Released app ids whose release failed: Athena still owns them and releases them next time */
    val stillOwned: Set<Int>,
    val reason: String?,
    val stillOwnedMetered: Set<Int> = emptySet(),
    val meteredVerify: String = ChainSnapshot.VERIFY_NONE
) {
    enum class Overall { ENFORCED, PARTIAL, FAILED }

    fun count(enforcement: AppEnforcement) = apps.values.count { it.enforcement == enforcement }

    /** Apps of [kind] in force, read back or not */
    fun blocked(kind: BlockKind) = apps.values.count {
        it.kind == kind && (it.enforcement == AppEnforcement.ENFORCED || it.enforcement == AppEnforcement.UNVERIFIED)
    }
}

/**
 * What Athena's app list asks of Android in Shizuku mode. Built from the stored rows and the uids Android has now (a
 * stored uid is stale after a reinstall). An app blocked on Wi-Fi and mobile data goes on OEM_DENY_3, one blocked on
 * mobile data only gets the metered deny, one blocked on Wi-Fi only goes to the network split. Apps that share a uid
 * share one verdict: blocked on a network if any of them is.
 */
class ShizukuRulePlan private constructor(
    /** App ids blocked on every network, sorted */
    val deny: IntArray,
    /** App ids blocked on mobile data only, sorted */
    val mobile: IntArray,
    /** App ids blocked on Wi-Fi only, sorted */
    val wifi: IntArray,
    /** Blocked app id -> the rows that asked for it */
    val deniedPackages: Map<Int, List<String>>,
    /** Rows that ask for a block Athena never sends */
    val notBlockable: Map<String, String>,
    /** Rows of packages Android doesn't have */
    val notInstalled: List<String>,
    /** App ids of installed rows that are not on OEM_DENY_3 and not Wi-Fi only */
    val allowedAppIds: IntArray,
    /** Allowed rows blocked anyway because another app with their uid is blocked */
    val sharedBlocked: List<String>
) {

    /**
     * The app ids to release on OEM_DENY_3: what Athena denied there before ([owned]) or held as Wi-Fi only
     * ([ownedWifi]) and no longer wants, and with [seed] (the first apply of this version) every other app, which
     * clears what earlier versions left behind once. The network split owns the bits of the apps it already holds; an
     * app new to it is released first, so the split starts from a clean bit.
     */
    fun releaseFor(owned: Set<Int>, ownedWifi: Set<Int>, seed: Boolean): IntArray {
        val release = (owned + ownedWifi).toMutableSet()
        if (seed) release += allowedAppIds.toList() + wifi.toList()
        release -= deny.toSet()
        release -= wifi.filter { it in ownedWifi }.toSet()
        return release.sorted().toIntArray()
    }

    /** The app ids to release from the metered deny: what Athena denied there before ([owned]) and no longer wants */
    fun meteredReleaseFor(owned: Set<Int>): IntArray = (owned - mobile.toSet()).sorted().toIntArray()

    /**
     * Maps what the user service wrote ([sync]) and read back ([snapshot]) to each blocked app, and [released] /
     * [meteredReleased] to the app ids Athena still owns.
     */
    fun evaluate(sync: SyncResult, snapshot: ChainSnapshot, released: IntArray, meteredReleased: IntArray = IntArray(0)): ShizukuEnforcement {
        val apps = LinkedHashMap<String, AppStatus>()
        val chainOff = snapshot.chain == 0 && deny.isNotEmpty()
        for (appId in deny) {
            val uids = sync.users.map { FirewallChain.uidOf(it, appId) }
            val writeError = uids.firstNotNullOfOrNull { sync.failed[it] }
            val rules = uids.map { snapshot.ruleOf(it) }
            val status = when {
                writeError != null -> AppStatus(AppEnforcement.FAILED, writeError, BlockKind.ALL)
                chainOff -> AppStatus(AppEnforcement.FAILED, CHAIN_OFF, BlockKind.ALL)
                else -> readBack(rules, BlockKind.ALL)
            }
            deniedPackages[appId].orEmpty().forEach { apps[it] = status }
        }
        for (appId in mobile) {
            val uids = sync.users.map { FirewallChain.uidOf(it, appId) }
            val writeError = uids.firstNotNullOfOrNull { sync.meteredFailed[it] }
            val status = if (writeError != null) {
                AppStatus(AppEnforcement.FAILED, writeError, BlockKind.MOBILE)
            } else {
                readBack(uids.map { snapshot.meteredRuleOf(it) }, BlockKind.MOBILE)
            }
            deniedPackages[appId].orEmpty().forEach { apps[it] = status }
        }
        val held = snapshot.wifi.toSet()
        for (appId in wifi) {
            val status = when {
                appId !in held -> AppStatus(AppEnforcement.FAILED, NO_SPLIT, BlockKind.WIFI)
                snapshot.wifiWatcher == WIFI_FAILED -> AppStatus(AppEnforcement.FAILED, WIFI_FAILED, BlockKind.WIFI)
                else -> AppStatus(AppEnforcement.ENFORCED, null, BlockKind.WIFI)
            }
            deniedPackages[appId].orEmpty().forEach { apps[it] = status }
        }
        notBlockable.forEach { (pkg, why) -> apps[pkg] = AppStatus(AppEnforcement.NOT_BLOCKABLE, why) }
        val stillOwned = released.filter { appId -> sync.users.any { sync.failed.containsKey(FirewallChain.uidOf(it, appId)) } }.toSet()
        val stillOwnedMetered = meteredReleased.filter { appId ->
            sync.users.any { sync.meteredFailed.containsKey(FirewallChain.uidOf(it, appId)) }
        }.toSet()
        val failed = apps.values.count { it.enforcement == AppEnforcement.FAILED }
        val (overall, reason) = when {
            sync.error != null -> ShizukuEnforcement.Overall.FAILED to sync.error
            chainOff -> ShizukuEnforcement.Overall.FAILED to (sync.chainError ?: CHAIN_OFF)
            snapshot.chain == FirewallChain.UNKNOWN && sync.chainError != null -> ShizukuEnforcement.Overall.FAILED to sync.chainError
            failed > 0 -> ShizukuEnforcement.Overall.PARTIAL to apps.values.firstOrNull { it.enforcement == AppEnforcement.FAILED }?.detail
            else -> ShizukuEnforcement.Overall.ENFORCED to null
        }
        return ShizukuEnforcement(overall, apps, snapshot.chain, snapshot.verify, stillOwned, reason, stillOwnedMetered, snapshot.meteredVerify)
    }

    private fun readBack(rules: List<Int>, kind: BlockKind): AppStatus = when {
        rules.any { it == FirewallChain.RULE_ALLOW } -> AppStatus(AppEnforcement.FAILED, NOT_DENIED, kind)
        rules.all { it == FirewallChain.RULE_DENY } -> AppStatus(AppEnforcement.ENFORCED, null, kind)
        else -> AppStatus(AppEnforcement.UNVERIFIED, null, kind)
    }

    /** True if [snapshot] already shows this plan in force, so a periodic check needs no write. */
    fun isInForce(snapshot: ChainSnapshot): Boolean {
        if (deny.isNotEmpty() && (snapshot.chain == 0 || snapshot.verify == ChainSnapshot.VERIFY_NONE)) return false
        if (mobile.isNotEmpty() && snapshot.meteredVerify == ChainSnapshot.VERIFY_NONE) return false
        if (!snapshot.wifi.contentEquals(wifi) || (wifi.isNotEmpty() && snapshot.wifiWatcher == WIFI_FAILED)) return false
        return deny.all { appId -> snapshot.users.all { snapshot.ruleOf(FirewallChain.uidOf(it, appId)) == FirewallChain.RULE_DENY } } &&
            mobile.all { appId -> snapshot.users.all { snapshot.meteredRuleOf(FirewallChain.uidOf(it, appId)) == FirewallChain.RULE_DENY } }
    }

    companion object {
        const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
        const val SYSTEM_UID = "system uid"
        const val SHIZUKU_APP = "Shizuku"
        const val CHAIN_OFF = "firewall chain is off"
        const val NOT_DENIED = "not denied after the write"
        const val NO_SPLIT = "Wi-Fi watcher not running"
        private const val WIFI_FAILED = "failed"

        fun isDenied(row: AccessRow): Boolean = !(row.internetAccess && row.cellularAccess)

        /**
         * The plan for [rows], with [uids] (package -> uid, as Android has it now). Null if [uids] is null: a partial
         * package list would release apps that should stay blocked.
         */
        fun build(rows: List<AccessRow>, uids: Map<String, Int>?, excluded: Set<String> = setOf(SHIZUKU_PACKAGE)): ShizukuRulePlan? {
            if (uids == null) return null
            val deniedPackages = sortedMapOf<Int, MutableList<String>>()
            val wifiOff = HashSet<Int>()
            val mobileOff = HashSet<Int>()
            val allowed = HashMap<Int, MutableList<String>>()
            val notBlockable = LinkedHashMap<String, String>()
            val notInstalled = ArrayList<String>()
            for (row in rows) {
                val uid = uids[row.packageID]
                if (uid == null) {
                    notInstalled += row.packageID
                    continue
                }
                val appId = FirewallChain.appIdOf(uid)
                val denied = isDenied(row)
                when {
                    row.packageID in excluded -> {
                        if (denied) notBlockable[row.packageID] = SHIZUKU_APP
                        // Released like an allowed app, should an earlier version have denied it
                        allowed.getOrPut(appId) { ArrayList() } += row.packageID
                    }
                    appId < FirewallChain.FIRST_APPLICATION_UID -> if (denied) notBlockable[row.packageID] = SYSTEM_UID
                    denied -> {
                        deniedPackages.getOrPut(appId) { ArrayList() } += row.packageID
                        if (!row.internetAccess) wifiOff += appId
                        if (!row.cellularAccess) mobileOff += appId
                    }
                    else -> allowed.getOrPut(appId) { ArrayList() } += row.packageID
                }
            }
            val deny = deniedPackages.keys.filter { it in wifiOff && it in mobileOff }.toIntArray()
            val mobile = deniedPackages.keys.filter { it !in wifiOff }.toIntArray()
            val wifi = deniedPackages.keys.filter { it !in mobileOff }.toIntArray()
            val sharedBlocked = allowed.filterKeys { it in deniedPackages }.values.flatten().sorted()
            val allowedAppIds = (allowed.keys.filter { it !in deniedPackages } + mobile.toList()).sorted().toIntArray()
            return ShizukuRulePlan(
                deny = deny,
                mobile = mobile,
                wifi = wifi,
                deniedPackages = deniedPackages,
                notBlockable = notBlockable,
                notInstalled = notInstalled,
                allowedAppIds = allowedAppIds,
                sharedBlocked = sharedBlocked
            )
        }
    }
}
