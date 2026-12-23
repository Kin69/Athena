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

package com.kin.athena.service.firewall.rule

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Process
import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.extensions.blockedWithoutRow
import com.kin.athena.core.utils.extensions.packageUids
import com.kin.athena.data.service.ConnectionStateManager
import com.kin.athena.data.service.NetworkManager
import com.kin.athena.domain.model.AccessRow
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.log.LogUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.firewall.model.FireWallModel
import com.kin.athena.service.firewall.model.FirewallResult
import com.kin.athena.service.firewall.utils.ConnectivityUtils
import com.kin.athena.service.vpn.network.transport.dns.DNSModel
import com.kin.athena.service.vpn.network.util.NetworkConstants
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import javax.inject.Inject

class AppRule @Inject constructor(
    private val applicationUseCases: ApplicationUseCases,
    private val preferencesUseCases: PreferencesUseCases,
    private val networkConnectionStateManager: ConnectionStateManager,
    private val connectionUtils: ConnectivityUtils,
    private val packageManager: PackageManager,
) : FirewallRule {
    // Written on IO, read on the tunnel and network threads
    @Volatile
    private var wifiBlockedUids: IntArray = IntArray(0)
    @Volatile
    private var cellularBlockedUids: IntArray = IntArray(0)
    @Volatile
    private var uidByPackage: Map<String, Int> = emptyMap()

    init {
        observePackages(updatedApplication = null)
    }

    /** Loads the rules again. The returned job completes once the new lists are in use. */
    fun observePackages(updatedApplication: Application?): Job {
        return CoroutineScope(Dispatchers.IO).launch {
            val startedAt = SystemClock.uptimeMillis()
            val packagesList = applicationUseCases.getApplications.execute()
            packagesList.fold(
                ifSuccess = { applications ->
                    // A stored uid can belong to an app that is gone, and after a reboot Android gives a freed uid to
                    // the next app installed. So only installed apps are enforced, each at the uid it has now.
                    val packages = installedApplications()
                    val installed = packages?.packageUids()
                    val enforced = if (installed == null) {
                        applications.filter { it.uid >= 0 }.map { AccessRow(it.packageID, it.uid, it.internetAccess, it.cellularAccess) }
                    } else {
                        applications.mapNotNull { app -> installed[app.packageID]?.let { AccessRow(app.packageID, it, app.internetAccess, app.cellularAccess) } }
                    }
                    // An app without a row yet (installed while Athena was not listening) gets the defaults as they are
                    // now, as in root mode. Without the package list the defaults cannot be applied to anyone.
                    val settings = preferencesUseCases.loadSettings.execute().fold(ifSuccess = { it }, ifFailure = { null })
                    val withoutRow = if (packages == null || installed == null || settings == null) emptyList() else {
                        packages.blockedWithoutRow(applications.mapTo(HashSet()) { it.packageID }, settings)
                    }
                    val rules = enforced + withoutRow
                    // A uid shared by several apps is blocked when any of its installed apps is blocked
                    val wifiBlocked = rules.filter { !it.internetAccess }.map { it.uid }.distinct().toIntArray()
                    val cellularBlocked = rules.filter { !it.cellularAccess }.map { it.uid }.distinct().toIntArray()

                    wifiBlockedUids = wifiBlocked
                    cellularBlockedUids = cellularBlocked
                    uidByPackage = rules.associate { it.packageID to it.uid }
                    Logger.debug {
                        val stored = applications.associate { it.packageID to it.uid }
                        val remapped = enforced.filter { stored[it.packageID] != it.uid }
                        "[Rules] App rules loaded in ${SystemClock.uptimeMillis() - startedAt} ms: apps=${applications.size} " +
                            "enforced=${enforced.size} notInstalled=${applications.size - enforced.size} remapped=${remapped.size}" +
                            (if (remapped.isEmpty()) "" else remapped.take(5).joinToString(prefix = " [", postfix = "]") { "${it.packageID}:${stored[it.packageID]}->${it.uid}" }) +
                            " withoutRow=${withoutRow.size}" +
                            (if (withoutRow.isEmpty()) "" else withoutRow.take(5).joinToString(prefix = " [", postfix = "]") { "${it.packageID}:${it.uid} wifi=${it.internetAccess} cell=${it.cellularAccess}" }) +
                            " defaults=wifi:${settings?.wiFiDefault} cell:${settings?.cellularDefault}" +
                            " wifiBlocked=${wifiBlocked.size} cellBlocked=${cellularBlocked.size} net=${networkConnectionStateManager.getCurrentConnectionType()}" +
                            (if (installed == null) " packages=unknown" else "") +
                            (updatedApplication?.let { app ->
                                val loaded = enforced.firstOrNull { it.packageID == app.packageID }
                                " changed=${app.packageID} uid=${loaded?.uid} wifi=${loaded?.internetAccess} cell=${loaded?.cellularAccess}"
                            } ?: "")
                    }
                },
                // The lists in use stay as they are
                ifFailure = { Logger.error("Failed to load the app rules: ${it.message}") }
            )
        }
    }

    // Every package installed for this user, null if Android's answer is unreadable
    private fun installedApplications(): List<ApplicationInfo>? = try {
        packageManager.getInstalledApplications(0)
    } catch (e: Exception) {
        Logger.error("Failed to read the installed packages: ${e.message}", e)
        null
    }

    /** The uid that owns the connection of [packet], or [Process.INVALID_UID]. */
    fun ownerUid(packet: FireWallModel): Int = connectionUtils.getConnectionOwnerUid(packet)

    /** The uid [packageId] was enforced with at the last load, or null when it is not installed. */
    fun currentUid(packageId: String): Int? = uidByPackage[packageId]

    /** The uids blocked on [type]: on no network (NONE) the uids blocked on either type, as in [check]. */
    fun blockedUids(type: NetworkManager.ConnectionType): IntArray {
        val wifiBlocked = wifiBlockedUids
        val cellularBlocked = cellularBlockedUids
        return when (type) {
            NetworkManager.ConnectionType.WIFI -> wifiBlocked.copyOf()
            NetworkManager.ConnectionType.MOBILE -> cellularBlocked.copyOf()
            NetworkManager.ConnectionType.NONE -> (wifiBlocked + cellularBlocked).distinct().toIntArray()
        }
    }

    override fun check(
        packet: FireWallModel,
        dnsModel: DNSModel?,
        logUseCases: LogUseCases,
        result: FirewallResult
    ): FirewallResult {
        if (packet.uid == 0) {
            packet.uid = connectionUtils.getConnectionOwnerUid(packet)
        } else {
            packet.shouldLog = false
        }

        // Athena's own traffic (blocklist downloads) is inside its VPN with the kernel TCP engine. It was never
        // subject to the per-app rules, so it stays allowed.
        if (packet.uid == Process.myUid()) return FirewallResult.ACCEPT

        // The type follows the default network at once (ConnectionStateManager's network callback). Ethernet and
        // other networks count as WIFI, see NetworkManager.getConnectionType.
        val isBlocked = when (networkConnectionStateManager.getCurrentConnectionType()) {
            NetworkManager.ConnectionType.WIFI -> { packet.isBlocked(wifiBlockedUids) }
            NetworkManager.ConnectionType.MOBILE -> {
                packet.networkType = NetworkManager.ConnectionType.MOBILE
                packet.isBlocked(cellularBlockedUids)
            }
            // No network, for example between losing Wi-Fi and getting mobile data: fail closed. The next network
            // can be either type, and a connection let through now would be opened on it.
            NetworkManager.ConnectionType.NONE -> {
                packet.networkType = NetworkManager.ConnectionType.NONE
                packet.isBlocked(wifiBlockedUids) || packet.isBlocked(cellularBlockedUids)
            }
        }

        return if (isBlocked) FirewallResult.DROP else FirewallResult.ACCEPT
    }

    // IPv6 fails closed: a connection without a known owner can be one of a blocked app
    private fun FireWallModel.isBlocked(blockedUids: IntArray): Boolean {
        if (uid in blockedUids) return true
        return isIPv6 && uid == Process.INVALID_UID && protocol != NetworkConstants.ICMP_PROTOCOL && blockedUids.isNotEmpty()
    }
}
