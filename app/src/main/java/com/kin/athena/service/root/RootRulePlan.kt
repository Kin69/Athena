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

package com.kin.athena.service.root

import android.content.pm.ApplicationInfo
import com.kin.athena.core.utils.extensions.packageUids
import com.kin.athena.domain.model.AccessRow
import com.kin.athena.domain.model.Settings
import com.kin.athena.service.shizuku.FirewallChain

class RootRulePlan(
    val wifi: List<Int>,
    val data: List<Int>,
    val blockedApps: Int,
    val notBlockable: List<String>
) {
    companion object {
        private const val SANDBOX_OFFSET = 10_000

        fun build(
            rows: List<AccessRow>,
            packages: List<ApplicationInfo>?,
            users: List<Int>,
            settings: Settings,
            ownUid: Int,
            sdkInt: Int
        ): RootRulePlan? {
            // A partial package list would unblock apps
            if (packages == null || packages.packageUids() == null) return null
            val byPackage = rows.associateBy { it.packageID }
            val ownAppId = FirewallChain.appIdOf(ownUid)
            val wifi = sortedMapOf<Int, Boolean>()
            val data = HashMap<Int, Boolean>()
            val notBlockable = ArrayList<String>()
            for (info in packages) {
                val appId = FirewallChain.appIdOf(info.uid)
                val row = byPackage[info.packageName]
                // No row: system apps and apps of other profiles pass, the rest get the defaults
                val (w, m) = when {
                    row != null -> !row.internetAccess to !row.cellularAccess
                    info.flags and ApplicationInfo.FLAG_SYSTEM != 0 -> false to false
                    info.flags and ApplicationInfo.FLAG_INSTALLED == 0 -> false to false
                    else -> !settings.wiFiDefault to !settings.cellularDefault
                }
                if (appId < FirewallChain.FIRST_APPLICATION_UID || appId == ownAppId) {
                    if (w || m) notBlockable += info.packageName
                    continue
                }
                // A shared uid is blocked when any of its apps is
                wifi[appId] = (wifi[appId] ?: false) || w
                data[appId] = (data[appId] ?: false) || m
            }
            val wifiUids = ArrayList<Int>()
            val dataUids = ArrayList<Int>()
            var blocked = 0
            for ((appId, w) in wifi) {
                val m = data[appId] == true
                if (!w && !m) continue
                blocked++
                for (user in users) {
                    val uid = FirewallChain.uidOf(user, appId)
                    // The app's SDK sandbox has INTERNET of its own
                    val uids = if (sdkInt >= 33) listOf(uid, uid + SANDBOX_OFFSET) else listOf(uid)
                    if (w) wifiUids += uids
                    if (m) dataUids += uids
                }
            }
            return RootRulePlan(wifiUids.sorted(), dataUids.sorted(), blocked, notBlockable)
        }
    }
}
