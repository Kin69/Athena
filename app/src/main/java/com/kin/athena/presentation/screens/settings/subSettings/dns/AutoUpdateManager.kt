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

package com.kin.athena.presentation.screens.settings.subSettings.dns

import android.content.Context
import androidx.work.Data
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.kin.athena.core.logging.Logger
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabaseUpdateWorker
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

object AutoUpdateManager {

    private const val AUTO_UPDATE_TAG = "auto_update_blocklists"
    private const val AUTO_UPDATE_WORK = "auto_update_blocklists"

    fun initializeAutoUpdate(context: Context, enabled: Boolean, intervalMs: Long) {
        Logger.debug { "[Blocklist] Auto-update init enabled=$enabled intervalMs=$intervalMs" }
        if (!enabled) {
            cancelAutoUpdate(context)
            return
        }

        val workManager = WorkManager.getInstance(context)

        // Check if auto-update worker is already scheduled
        val existingWork = workManager.getWorkInfosByTag(AUTO_UPDATE_TAG)
        try {
            if (existingWork.get().any { it.state == WorkInfo.State.ENQUEUED || it.state == WorkInfo.State.RUNNING }) {
                Logger.debug { "[Blocklist] Auto-update already scheduled" }
                return
            }
        } catch (e: Exception) {
            // Proceed with scheduling if check fails
            Logger.debug(e) { "[Blocklist] Cannot check the scheduled auto-update, scheduling it again" }
        }

        scheduleAutoUpdateWorker(context, intervalMs)
    }

    /**
     * Keeps the auto-update that is queued or running when it already has this interval. A new schedule runs at once,
     * so opening the DNS screen with unchanged settings must not replace it.
     */
    suspend fun ensureAutoUpdateScheduled(context: Context, intervalMs: Long, enabled: Boolean) {
        if (!enabled) {
            cancelAutoUpdate(context)
            return
        }

        val workManager = WorkManager.getInstance(context)
        val intervalMillis = TimeUnit.MINUTES.toMillis(intervalMinutes(intervalMs))
        val scheduled = try {
            withContext(Dispatchers.IO) {
                val unique = workManager.getWorkInfosForUniqueWork(AUTO_UPDATE_WORK).get().filter { !it.state.isFinished }
                val tagged = workManager.getWorkInfosByTag(AUTO_UPDATE_TAG).get().filter { !it.state.isFinished }
                // Work queued by an older version has the tag but no unique name, and is replaced
                unique.size == 1 && tagged.map { it.id } == unique.map { it.id } &&
                    unique[0].periodicityInfo?.repeatIntervalMillis == intervalMillis
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Logger.debug(e) { "[Blocklist] Cannot check the scheduled auto-update, scheduling it again" }
            false
        }

        if (scheduled) {
            Logger.debug { "[Blocklist] Auto-update already scheduled every ${intervalMinutes(intervalMs)} min" }
            return
        }
        scheduleAutoUpdateWorker(context, intervalMs)
    }

    fun scheduleAutoUpdateWorker(context: Context, intervalMs: Long, enabled: Boolean = true) {
        val workManager = WorkManager.getInstance(context)

        // Cancel existing auto-update work
        workManager.cancelAllWorkByTag(AUTO_UPDATE_TAG)

        if (!enabled) {
            return
        }

        val intervalMinutes = intervalMinutes(intervalMs)
        Logger.debug { "[Blocklist] Auto-update scheduled every $intervalMinutes min" }

        val autoUpdateRequest = PeriodicWorkRequestBuilder<RuleDatabaseUpdateWorker>(
            intervalMinutes, TimeUnit.MINUTES
        )
            .addTag(AUTO_UPDATE_TAG)
            .setInputData(
                Data.Builder()
                    .putBoolean("auto_update", true)
                    .build()
            )
            .build()

        workManager.enqueueUniquePeriodicWork(AUTO_UPDATE_WORK, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, autoUpdateRequest)
    }

    fun cancelAutoUpdate(context: Context) {
        Logger.debug { "[Blocklist] Auto-update cancelled" }
        val workManager = WorkManager.getInstance(context)
        workManager.cancelAllWorkByTag(AUTO_UPDATE_TAG)
    }

    // Minimum interval for PeriodicWorkRequest is 15 minutes
    private fun intervalMinutes(intervalMs: Long): Long = maxOf(15L, intervalMs / (60 * 1000L))
}