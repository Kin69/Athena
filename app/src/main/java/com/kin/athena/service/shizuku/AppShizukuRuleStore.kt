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
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.extensions.blockedWithoutRow
import com.kin.athena.core.utils.extensions.keptPackageUids
import com.kin.athena.core.utils.extensions.packageUids
import com.kin.athena.domain.model.AccessRow
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import kotlinx.coroutines.flow.Flow

/** The controller's view of the app list (Room), Android's packages and Settings. */
class AppShizukuRuleStore(
    private val context: Context,
    private val applicationUseCases: ApplicationUseCases,
    private val preferencesUseCases: PreferencesUseCases
) : ShizukuRuleStore {

    override suspend fun accessRows(): List<AccessRow>? {
        val rows = applicationUseCases.getAccessRows.execute().fold(
            ifSuccess = { it },
            ifFailure = {
                Logger.error("Failed to read the app list for the Shizuku firewall: ${it.message}")
                return null
            }
        )
        val settings = preferencesUseCases.loadSettings.execute().fold(
            ifSuccess = { it },
            ifFailure = {
                Logger.error("Failed to load settings for the Shizuku firewall: ${it.message}")
                return null
            }
        )
        if (settings.wiFiDefault && settings.cellularDefault) return rows
        // An app without a row yet (installed while Athena was not listening) gets the defaults as they are now, as in
        // root mode. Never without them: an incomplete list would release apps the defaults block.
        val packages = try {
            context.packageManager.getInstalledApplications(0).takeIf { it.packageUids() != null }
        } catch (e: Exception) {
            Logger.error("Failed to read the installed packages for the Shizuku firewall: ${e.message}", e)
            null
        } ?: return null
        val withoutRow = packages.blockedWithoutRow(rows.mapTo(HashSet()) { it.packageID }, settings)
        if (withoutRow.isNotEmpty()) {
            Logger.debug {
                "[Shizuku] ${withoutRow.size} apps without a row get the defaults (wifi=${settings.wiFiDefault} cell=${settings.cellularDefault}): " +
                    withoutRow.take(5).joinToString { it.packageID }
            }
        }
        return rows + withoutRow
    }

    override fun observeAccessRows(): Flow<List<AccessRow>> = applicationUseCases.observeAccessRows.execute()

    // Also apps uninstalled with -k, archived or installed only in another user: they keep their uid
    override fun packageUids(): Map<String, Int>? = context.packageManager.keptPackageUids()

    override suspend fun loadState(): StoredShizukuState? = preferencesUseCases.loadSettings.execute().fold(
        ifSuccess = { it.toShizukuState() },
        ifFailure = {
            Logger.error("Failed to load settings for the Shizuku firewall: ${it.message}")
            null
        }
    )

    override suspend fun saveState(transform: (StoredShizukuState) -> StoredShizukuState): Boolean =
        // One DataStore edit: written to disk before it returns
        preferencesUseCases.updateSettings.execute { settings ->
            val next = transform(settings.toShizukuState())
            settings.copy(
                shizukuOwnedAppIds = next.owned?.sorted()?.joinToString(","),
                shizukuChainFoundOff = next.chainFoundOff,
                shizukuMeteredAppIds = next.ownedMetered.sorted().joinToString(","),
                shizukuWifiAppIds = next.ownedWifi.sorted().joinToString(",")
            )
        }.fold(
            ifSuccess = { true },
            ifFailure = {
                Logger.error("Failed to save the Shizuku firewall's app ids: ${it.message}")
                false
            }
        )

    override suspend fun saveRunState(running: Boolean): Boolean =
        preferencesUseCases.updateSettings.execute { settings ->
            // A start or stop since then decided already
            if (settings.firewallRunningUnknown) settings.copy(firewallRunning = running, firewallRunningUnknown = false) else settings
        }.fold(
            ifSuccess = { true },
            ifFailure = {
                Logger.error("Failed to save the run state of 1.80 for the Shizuku firewall: ${it.message}")
                false
            }
        )

    private fun Settings.toShizukuState() = StoredShizukuState(
        wanted = useShizukuMode == true && firewallRunning,
        runStateUnknown = useShizukuMode == true && firewallRunningUnknown,
        owned = shizukuOwnedAppIds?.toAppIds(),
        chainFoundOff = shizukuChainFoundOff,
        updated = updated,
        ownedMetered = shizukuMeteredAppIds?.toAppIds().orEmpty(),
        ownedWifi = shizukuWifiAppIds?.toAppIds().orEmpty()
    )

    private fun String.toAppIds() = split(",").mapNotNull { it.trim().toIntOrNull() }.toSet()

    // Installed over an earlier version at least once
    private val updated: Boolean by lazy {
        try {
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            info.lastUpdateTime != info.firstInstallTime
        } catch (e: Exception) {
            true
        }
    }
}
