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

package com.kin.athena.data.service

import android.Manifest
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import com.kin.athena.core.utils.Error
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.Result
import com.kin.athena.core.utils.extensions.packageUids
import com.kin.athena.core.utils.extensions.reconcileApplications
import com.kin.athena.core.utils.extensions.usesGooglePlayServices
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlin.coroutines.cancellation.CancellationException
import com.kin.athena.core.utils.extensions.isListedAsSystem

class PackageLoader(
    private val packageManager: PackageManager,
    private val applicationUseCases: ApplicationUseCases
) {

    /**
     * Brings the stored rows in line with the installed apps: follows changed uids, adds a row for every app [settings]
     * shows that has none yet, and fixes missing labels and Google Play services flags. New rows are saved in batches
     * of [ADD_BATCH_SIZE] as their labels are read, the rows the list shows first; [onRowsAdded] follows each batch, see
     * [addNewApplications]. Returns the number of rows added.
     */
    suspend fun loadPackages(settings: Settings, onRowsAdded: suspend (added: Int, moreShown: Boolean) -> Unit = { _, _ -> }): Result<Int, Error> = withContext(Dispatchers.IO) {
        try {
            val startedAt = SystemClock.uptimeMillis()
            // Only decides which new apps are labelled first, so it is read while the list is
            val launcherApps = async { launcherPackages() }
            // One list for both: the reconcile needs the kept packages, the rows only the installed ones
            val packages = packageManager.getInstalledApplications(PackageManager.MATCH_UNINSTALLED_PACKAGES)
            val listedAt = SystemClock.uptimeMillis()
            // Before the list is shown: apps uninstalled or reinstalled while no receiver was listening
            packageManager.reconcileApplications(applicationUseCases, by = "list", kept = packages.packageUids())
            val installed = packages.filter { it.flags and ApplicationInfo.FLAG_INSTALLED != 0 }
            val shown = installed.filter { it.isShownBy(settings) }

            val stored = applicationUseCases.getExistingPackageIds.execute(shown.map { it.packageName }).toHashSet()
            val newApps = shown.filter { it.packageName !in stored }
            val labelsAt = SystemClock.uptimeMillis()
            // Not the first scan: preinstalled apps without a row were hidden and allowed until now (Chrome, Gmail and
            // others up to 1.80), so listing them must not block them
            val added = if (newApps.isEmpty()) 0 else addNewApplications(newApps, settings, launcherApps.await(), keepSystemAllowed = stored.isNotEmpty(), onRowsAdded)
            launcherApps.cancel()
            Logger.debug {
                "[Pkg] Listed in ${listedAt - startedAt} ms, reconciled in ${labelsAt - listedAt} ms, " +
                    "added ${newApps.size} new apps in ${SystemClock.uptimeMillis() - labelsAt} ms"
            }

            // One read for the label and Google Play services passes, one transaction for what they fix
            applicationUseCases.getApplications.execute().fold(
                ifSuccess = { rows -> saveCorrections(rows, installed.associateBy { it.packageName }) },
                ifFailure = { Logger.error("Failed to read applications after the scan: ${it.message}") }
            )
            Logger.debug {
                "[Pkg] Scanned ${packages.size} packages in ${SystemClock.uptimeMillis() - startedAt} ms: " +
                    "installed=${installed.size} shown=${shown.size} added=$added"
            }
            Result.Success(added)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Logger.error("Error while loading packages: ${e.message}", e)
            Result.Failure(Error.ServerError(e.message ?: "Error while loading packages"))
        }
    }

    /**
     * Saves the label of rows that have none, looked up only for apps with a label of their own (the others are shown
     * by package name for good), and the Google Play services and system app flags where they are wrong.
     */
    private suspend fun saveCorrections(rows: List<Application>, installed: Map<String, ApplicationInfo>) {
        val corrected = rows.mapNotNull { row ->
            val info = installed[row.packageID]
            val label = if ((row.displayName.isEmpty() || row.displayName == row.packageID) && info?.hasOwnLabel() == true) {
                try {
                    packageManager.getApplicationLabel(info).toString().takeIf { it.isNotEmpty() && it != row.displayName }
                } catch (e: Exception) {
                    Logger.debug { "[Pkg] No label for ${row.packageID}: ${e.message}" }
                    null
                }
            } else null
            val usesGooglePlayServices = row.usesGooglePlayServices()
            // Rows saved before an app joined VisibleSystemApps still say "system"
            val systemApp = info?.isListedAsSystem() ?: row.systemApp
            if (label == null && usesGooglePlayServices == row.usesGooglePlayServices && systemApp == row.systemApp) return@mapNotNull null
            row.copy(displayName = label ?: row.displayName, usesGooglePlayServices = usesGooglePlayServices, systemApp = systemApp)
        }
        if (corrected.isEmpty()) return
        applicationUseCases.updateScannedInfo.execute(corrected).fold(
            ifSuccess = { Logger.debug { "[Pkg] Corrected ${corrected.size} rows: ${corrected.joinToString { "${it.packageID}=${it.displayName}" }}" } },
            ifFailure = { Logger.error("Failed to save the labels of ${corrected.size} applications: ${it.message}") }
        )
    }

    /**
     * Saves rows for [apps] in batches and returns how many were saved. The apps the list shows come first, those in
     * [launcherApps] before the others, then the apps the filters hide. Labels that load the app's resources are
     * looked up on [LABEL_DISPATCHER], and the next batch's lookups go on while a batch is saved. [onRowsAdded] gets
     * each batch's size and whether rows the list shows are still to come.
     */
    private suspend fun addNewApplications(
        apps: List<ApplicationInfo>,
        settings: Settings,
        launcherApps: Set<String>,
        keepSystemAllowed: Boolean,
        onRowsAdded: suspend (added: Int, moreShown: Boolean) -> Unit
    ): Int = coroutineScope {
        // One query for all, so the rows the list shows (with INTERNET, unless offline apps are shown) are known
        // before any label is read
        val internetHolders = internetHolders()
        val (shown, hidden) = apps.map { it to it.requiresNetwork(internetHolders) }
            .partition { (_, requiresNetwork) -> settings.showOfflinePackages || requiresNetwork }
        // Stable: within each group the apps keep the order Android listed them in
        val groups = listOf(shown.sortedByDescending { (info, _) -> info.packageName in launcherApps }, hidden).map { group ->
            group.map { (info, requiresNetwork) ->
                if (info.labelNeedsResources()) {
                    async(LABEL_DISPATCHER) { info.toNewApplication(settings, requiresNetwork, keepSystemAllowed) }
                } else {
                    // The label is in the ApplicationInfo itself, or there is none and the package name is shown
                    CompletableDeferred(info.toNewApplication(settings, requiresNetwork, keepSystemAllowed))
                }
            }
        }
        var added = 0
        var shownLeft = shown.size
        groups.forEachIndexed { index, group ->
            group.chunked(ADD_BATCH_SIZE).forEach { batch ->
                val newApplications = batch.awaitAll().filterNotNull()
                if (index == 0) shownLeft -= batch.size
                if (newApplications.isEmpty()) return@forEach
                Logger.debug { "[Pkg] New apps (wifi=${settings.wiFiDefault} cell=${settings.cellularDefault}): ${newApplications.joinToString { "${it.packageID}/${it.uid}" }}" }
                applicationUseCases.addApplications.execute(newApplications).fold(
                    ifSuccess = {
                        added += newApplications.size
                        onRowsAdded(newApplications.size, shownLeft > 0)
                    },
                    ifFailure = { Logger.error("Failed to add ${newApplications.size} applications: ${it.message}") }
                )
            }
            // Also when the last shown batch could not be saved, or no new app is shown
            if (index == 0) onRowsAdded(0, false)
        }
        added
    }

    /** Packages with an icon in the launcher, the apps people look for first. Empty if Android does not answer. */
    private fun launcherPackages(): Set<String> = try {
        packageManager.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .mapTo(HashSet()) { it.activityInfo.packageName }
    } catch (e: Exception) {
        Logger.debug { "[Pkg] Cannot list the launcher apps: ${e.message}" }
        emptySet()
    }

    /** Every package granted INTERNET, in one query instead of one check per app. Null if Android does not answer. */
    private fun internetHolders(): Set<String>? = try {
        packageManager.getPackagesHoldingPermissions(arrayOf(Manifest.permission.INTERNET), PackageManager.MATCH_UNINSTALLED_PACKAGES)
            .mapTo(HashSet()) { it.packageName }
    } catch (e: Exception) {
        Logger.debug { "[Pkg] Cannot list the apps with INTERNET: ${e.message}" }
        null
    }

    // A holder is granted INTERNET by the same check; the others are checked one by one, in case the query left one out
    private fun ApplicationInfo.requiresNetwork(internetHolders: Set<String>?): Boolean =
        packageName in internetHolders.orEmpty() || try {
            packageManager.checkPermission(Manifest.permission.INTERNET, packageName) == PackageManager.PERMISSION_GRANTED
        } catch (e: Exception) {
            Logger.debug { "[Pkg] Cannot check INTERNET for $packageName: ${e.message}" }
            true // Default to true for safety
        }

    /** The new row of this app, null if it cannot be read: one broken package never stops the others. */
    private fun ApplicationInfo.toNewApplication(settings: Settings, requiresNetwork: Boolean, keepSystemAllowed: Boolean): Application? = try {
        val allowed = keepSystemAllowed && flags and ApplicationInfo.FLAG_SYSTEM != 0 && !isListedAsSystem()
        val displayName = try {
            packageManager.getApplicationLabel(this).toString()
        } catch (e: Exception) {
            Logger.debug { "[Pkg] No label for $packageName: ${e.message}" }
            packageName
        }
        val application = Application(
            packageID = packageName,
            uid = uid,
            systemApp = isListedAsSystem(),
            usesGooglePlayServices = false,
            internetAccess = allowed || settings.wiFiDefault,
            cellularAccess = allowed || settings.cellularDefault,
            displayName = displayName,
            lastUpdated = System.currentTimeMillis(),
            requiresNetwork = requiresNetwork
        )
        application.copy(usesGooglePlayServices = application.usesGooglePlayServices())
    } catch (e: Exception) {
        Logger.error("Failed to read the new app $packageName: ${e.message}", e)
        null
    }

    private companion object {
        // A screenful and a half: the first rows come quickly, and a few hundred new apps take about twenty writes
        const val ADD_BATCH_SIZE = 15

        // Each label lookup loads the app's resources from storage. A few in parallel are much faster than one at a
        // time; more only compete for storage and for the CPU the UI needs. On Android 11 and older, resource loading
        // holds a lock the main thread needs as well, so lookups in parallel there can stall the UI: one at a time
        val LABEL_DISPATCHER = Dispatchers.IO.limitedParallelism(
            when {
                Build.VERSION.SDK_INT <= Build.VERSION_CODES.R -> 1
                Runtime.getRuntime().availableProcessors() <= 4 -> 2
                else -> 3
            }
        )
    }
}

// Athena itself is never listed; system and disabled apps only when the filters show them
private fun ApplicationInfo.isShownBy(settings: Settings): Boolean =
    packageName != "com.kin.athena" &&
        (settings.showSystemPackages || !isListedAsSystem()) &&
        (settings.showOfflinePackages || enabled)

// getApplicationLabel falls back to the package name when an app has neither
private fun ApplicationInfo.hasOwnLabel() = labelRes != 0 || nonLocalizedLabel != null

// getApplicationLabel returns nonLocalizedLabel as it is; only a label resource has to be loaded from the app
private fun ApplicationInfo.labelNeedsResources() = labelRes != 0 && nonLocalizedLabel == null
