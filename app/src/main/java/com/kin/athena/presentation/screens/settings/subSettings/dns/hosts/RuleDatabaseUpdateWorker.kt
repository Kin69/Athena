/* Copyright (C) 2024 Charles Lombardo <clombardo169@gmail.com>
 *
 * Derived from DNS66:
 * Copyright (C) 2016 - 2019 Julian Andres Klode <jak@jak-linux.org>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */


package com.kin.athena.presentation.screens.settings.subSettings.dns.hosts

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.hilt.work.HiltWorker
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.kin.athena.core.logging.Logger
import com.kin.athena.presentation.config
import com.kin.athena.service.utils.manager.FirewallManager
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.util.concurrent.ConcurrentHashMap
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference

@HiltWorker
class RuleDatabaseUpdateWorker @AssistedInject constructor(
    @Assisted private val context: Context,
    @Assisted private val params: WorkerParameters,
    private val firewallManager: FirewallManager,
) : CoroutineWorker(context, params) {

    companion object {
        private val lastErrorsRef = AtomicReference<MutableList<String>?>(null)
        var lastErrors: MutableList<String>?
            get() = lastErrorsRef.get()
            set(value) = lastErrorsRef.set(value)

        private const val DATABASE_UPDATE_TIMEOUT = 3600000L
        private const val PROGRESS_INTERVAL_MILLIS = 150L

        @SuppressLint("MutableCollectionMutableState")
        var doneNames = MutableStateFlow(mutableListOf<String>())

        private val _isRefreshing = MutableStateFlow(false)

        // One queue for the refreshes and list updates, so their downloads and reloads never run side by side
        private const val UPDATE_WORK = "blocklist_update"
        private const val KEY_ALL_FAILED = "all_failed"
        private const val KEY_AUTO_UPDATE = "auto_update"
        // The auto-update as one of the queued updates, see enqueueAutoUpdate
        private const val KEY_QUEUED = "queued"
        private const val KEY_RELOAD_IF_FAILED = "reload_if_failed"

        /** Downloads every list and reloads the rules. A refresh or list update that is already queued or running covers it. */
        fun enqueueRefresh(context: Context) {
            val request = OneTimeWorkRequestBuilder<RuleDatabaseUpdateWorker>().build()
            Logger.debug { "[Blocklist] Refresh of all lists requested work=${request.id}" }
            WorkManager.getInstance(context).enqueueUniqueWork(UPDATE_WORK, ExistingWorkPolicy.KEEP, request)
        }

        /**
         * Downloads [lists] and reloads the rules after the updates queued before it, so the latest selection is loaded last.
         * Without [reloadIfFailed] it ends at once when no list came: nothing changed, and a reload takes many seconds.
         */
        fun enqueueListUpdate(context: Context, lists: Array<String>, reloadIfFailed: Boolean = true): UUID {
            val request = OneTimeWorkRequestBuilder<RuleDatabaseUpdateWorker>()
                .setInputData(workDataOf("target_lists" to lists, KEY_RELOAD_IF_FAILED to reloadIfFailed))
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(UPDATE_WORK, ExistingWorkPolicy.APPEND_OR_REPLACE, request)
            return request.id
        }

        /**
         * The periodic auto-update's run only queues the update behind the refreshes and list updates, so the two
         * never download the same lists or reload the rules side by side.
         */
        private fun enqueueAutoUpdate(context: Context) {
            val request = OneTimeWorkRequestBuilder<RuleDatabaseUpdateWorker>()
                .setInputData(workDataOf(KEY_AUTO_UPDATE to true, KEY_QUEUED to true))
                .build()
            Logger.debug { "[Blocklist] Auto-update queued work=${request.id}" }
            WorkManager.getInstance(context).enqueueUniqueWork(UPDATE_WORK, ExistingWorkPolicy.APPEND_OR_REPLACE, request)
        }

        /** The update finished and at least one of its lists was downloaded or already up to date. */
        fun isSuccessful(workInfo: WorkInfo): Boolean =
            workInfo.state == WorkInfo.State.SUCCEEDED && !workInfo.outputData.getBoolean(KEY_ALL_FAILED, false)
    }

    private val errors = ArrayList<String>()
    private val pending = ArrayList<String>()
    private val done = ArrayList<String>()

    // How much of each list came, 0 to 1
    private val received = ConcurrentHashMap<String, Float>()

    /** A list whose size the server doesn't say never reports, and counts once it is here. */
    fun onProgress(item: Host, part: Float) {
        received[item.data] = part.coerceIn(0f, 1f)
    }

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        // Check if this is an auto-update
        val isAutoUpdate = inputData.getBoolean(KEY_AUTO_UPDATE, false)
        if (isAutoUpdate && !inputData.getBoolean(KEY_QUEUED, false)) {
            enqueueAutoUpdate(context)
            return@withContext Result.success()
        }

        val start = System.currentTimeMillis()
        _isRefreshing.value = true
        
        // Check if we should update specific lists only
        val targetLists = inputData.getStringArray("target_lists")
        val hostsToProcess = if (targetLists != null && targetLists.isNotEmpty()) {
            config.hosts.items.filter { targetLists.contains(it.data) }
        } else {
            // Only the lists in use: one that is off is downloaded when it is turned on
            config.hosts.items.filter { it.state != HostState.IGNORE }
        }

        val updateType = if (isAutoUpdate) "auto-update" else "manual update"
        Logger.info("DNS blocklist $updateType started: ${hostsToProcess.size} lists to process")
        Logger.debug {
            "[Blocklist] Worker id=$id attempt=$runAttemptCount targets=${targetLists?.size ?: "all"} " +
                "lists=${hostsToProcess.joinToString { "${it.title}(${it.state})" }}"
        }

        // Set initial progress
        setProgress(workDataOf("progress" to 0, "stage" to "downloading"))

        // Process downloads in parallel
        val jobs = mutableListOf<Deferred<Unit>>()
        var totalJobs = 0
        hostsToProcess.forEach {
            // An error in one list must not cancel the downloads of the others
            try {
                val update = RuleDatabaseItemUpdate(context, this@RuleDatabaseUpdateWorker, it)
                if (update.shouldDownload()) {
                    totalJobs++
                    val job = async {
                        try {
                            update.run()
                        } catch (e: Exception) {
                            addError(it, e.toString())
                        } finally {
                            onProgress(it, 1f)
                        }
                    }
                    job.start()
                    jobs.add(job)
                } else {
                    Logger.debug { "[Blocklist] Not downloading ${it.title}: state=${it.state}" }
                }
            } catch (e: Exception) {
                addError(it, e.toString())
            }
        }
        Logger.debug { "[Blocklist] Downloading $totalJobs of ${hostsToProcess.size} lists" }

        releaseGarbagePermissions()

        // Wait for all downloads with timeout and update progress
        try {
            withTimeout(DATABASE_UPDATE_TIMEOUT) {
                // 0-70% for downloading
                val ticker = launch {
                    var shown = 0
                    while (true) {
                        val part = (received.values.sum() * 70 / totalJobs.coerceAtLeast(1)).toInt()
                        if (part > shown) {
                            shown = part
                            setProgress(workDataOf("progress" to part, "stage" to "downloading"))
                        }
                        delay(PROGRESS_INTERVAL_MILLIS)
                    }
                }
                jobs.awaitAll()
                ticker.cancelAndJoin()
            }
        } catch (_: TimeoutCancellationException) {
            Logger.warn("DNS update timeout: Some downloads did not complete within ${DATABASE_UPDATE_TIMEOUT}ms")
        }

        if (errors.isNotEmpty() && done.isEmpty() && !inputData.getBoolean(KEY_RELOAD_IF_FAILED, true)) {
            Logger.warn("No list downloaded, ${errors.size} errors (${System.currentTimeMillis() - start}ms total)")
            postExecute()
            return@withContext Result.success(workDataOf(KEY_ALL_FAILED to true))
        }

        // Update progress for parsing stage
        setProgress(workDataOf("progress" to 75, "stage" to "parsing"))

        // Update domains once after all downloads complete with progress callback
        Logger.info("Reloading domain rules from downloaded files")
        val reloadStart = System.currentTimeMillis()
        firewallManager.updateDomains { progress ->
            setProgress(workDataOf("progress" to progress, "stage" to "parsing"))
        }
        Logger.debug { "[Blocklist] Domain rules reloaded in ${System.currentTimeMillis() - reloadStart} ms" }

        val duration = System.currentTimeMillis() - start
        val successCount = done.size
        val errorCount = errors.size

        Logger.info("DNS blocklist $updateType completed: ${successCount} succeeded, ${errorCount} failed (${duration}ms total)")

        postExecute()

        // Consider it a success if:
        // 1. There were no errors at all, OR
        // 2. There were some errors but at least some succeeded (partial success is still success)
        // This handles both fresh downloads and cases where download fails but cached file was loaded
        if (errors.isNotEmpty() && successCount == 0) {
            // Only fail if ALL operations failed with no successes. Reported in the output, because a failed work
            // would also fail the list updates queued behind it.
            Logger.warn("All downloads failed with ${errorCount} errors")
            Result.success(workDataOf(KEY_ALL_FAILED to true))
        } else {
            // Set final progress to 100% on success
            setProgress(workDataOf("progress" to 100, "stage" to "complete"))
            if (errors.isNotEmpty()) {
                Logger.info("Completed with ${successCount} successes and ${errorCount} errors (partial success)")
            }
            Result.success()
        }
    }

    private fun releaseGarbagePermissions() {
        val contentResolver = context.contentResolver
        var releasedCount = 0
        for (permission in contentResolver.persistedUriPermissions) {
            if (isGarbage(permission.uri)) {
                contentResolver.releasePersistableUriPermission(permission.uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
                releasedCount++
            }
        }
        if (releasedCount > 0) {
            Logger.debug("Released $releasedCount unused URI permissions")
        }
    }

    private fun isGarbage(uri: Uri): Boolean {
        for (item in config.hosts.items) {
            if (Uri.parse(item.data) == uri) {
                return false
            }
        }
        return true
    }

    @Synchronized
    private fun updateProgressNotification() {
        val builder = StringBuilder()
        for (p in pending) {
            if (builder.isNotEmpty()) {
                builder.append("\n")
            }
            builder.append(p)
        }
    }

    @Synchronized
    private fun postExecute() {
        if (!errors.isEmpty()) {
            lastErrors = errors
        }
        _isRefreshing.value = false
    }

    @Synchronized
    fun addError(item: Host, message: String) {
        Logger.warn("${item.title}: $message")
        errors.add("${item.title}\n$message")
    }

    @Synchronized
    fun addDone(item: Host) {
        Logger.debug { "[Blocklist] Done ${item.title}" }
        // Don't update domains here - wait until all downloads complete
        pending.remove(item.title)
        done.add(item.title)
        doneNames.value = doneNames.value.toMutableList().apply { add(item.title) }
        updateProgressNotification()
    }
    @Synchronized
    fun addBegin(item: Host) {
        Logger.debug { "[Blocklist] Begin ${item.title}" }
        pending.add(item.title)
        updateProgressNotification()
    }
}