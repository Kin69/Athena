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

import android.content.Context
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.Error
import com.kin.athena.core.utils.Result
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Runs the package scan of [PackageLoader] for the whole process, one at a time. A scan requested while one with the
 * same filters runs joins it, so the app list can wait for the scan [startIfEmpty] started on a first start.
 */
class PackageScanner(
    private val context: Context,
    private val applicationUseCases: ApplicationUseCases,
    private val preferencesUseCases: PreferencesUseCases,
    private val scope: CoroutineScope
) {
    // What a scan adds rows for. Scans with the same filters give the same rows
    private data class Filters(val showSystem: Boolean, val showOffline: Boolean, val wifi: Boolean, val cellular: Boolean)

    private class Scan(val filters: Filters, val result: Deferred<Result<Int, Error>>)

    private val lock = Mutex()
    private var current: Scan? = null

    /**
     * Starts the first scan when nothing is stored yet (first start, or data cleared), so it runs while the splash
     * screen and the first-start help are shown. Returns at once; later starts show the stored list and scan from it.
     */
    fun startIfEmpty() {
        scope.launch(Dispatchers.IO) {
            val stored = applicationUseCases.getFilteredApplications.execute(
                showSystemPackages = true, showOfflinePackages = true, searchQuery = "", limit = 1
            ).fold(ifSuccess = { it.totalCount > 0 }, ifFailure = { true })
            if (stored) return@launch
            val settings = preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { it },
                ifFailure = {
                    Logger.error("Failed to load settings for the first app scan: ${it.message}")
                    return@launch
                }
            )
            Logger.debug { "[Pkg] Nothing stored, starting the first app scan" }
            scan(settings)
        }
    }

    /** Scans with the filters and access defaults of [settings], or waits for the running scan if it has the same. */
    suspend fun scan(settings: Settings): Result<Int, Error> {
        val filters = Filters(settings.showSystemPackages, settings.showOfflinePackages, settings.wiFiDefault, settings.cellularDefault)
        val scan = lock.withLock {
            current?.takeIf { it.filters == filters && it.result.isActive } ?: run {
                val previous = current?.result
                // Not the caller's scope: a scan the list stops waiting for still finishes its writes
                Scan(filters, scope.async(Dispatchers.IO) {
                    previous?.join()
                    PackageLoader(context.packageManager, applicationUseCases).loadPackages(settings)
                }).also { current = it }
            }
        }
        return scan.result.await()
    }
}
