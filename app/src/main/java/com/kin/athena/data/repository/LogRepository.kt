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

package com.kin.athena.data.repository

import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.constants.AppConstants
import com.kin.athena.data.local.provider.DatabaseProvider
import com.kin.athena.domain.model.Log
import com.kin.athena.domain.model.LogDestinationCount
import com.kin.athena.domain.model.LogIdRange
import com.kin.athena.domain.repository.LogRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import javax.inject.Inject

/**
 * New entries are queued and written by one coroutine, at most once a second and in one transaction, so a busy
 * firewall neither opens a transaction per connection nor wakes the log screens for each one. The same coroutine
 * keeps the table to [AppConstants.DatabaseConstants.MAX_LOGS] entries no older than
 * [AppConstants.DatabaseConstants.MAX_LOG_AGE_MS], deleting in chunks once enough has piled up.
 */
class LogRepositoryImpl @Inject constructor(
    private val provider: DatabaseProvider,
    externalScope: CoroutineScope
) : LogRepository {

    // Filled by the firewall threads, emptied by the writer
    private val pending = ArrayList<Log>()
    private val wake = Channel<Unit>(Channel.CONFLATED)
    // A batch is written either before or after "delete all", never across it
    private val writeLock = Mutex()
    // Writer coroutine, or under writeLock
    private var insertedSinceTrim = 0
    private var lastAgeTrim = 0L
    private var dropped = 0

    init {
        externalScope.launch(Dispatchers.IO) { writeLoop() }
    }

    override suspend fun insertLog(log: Log) {
        val queued = synchronized(pending) {
            if (pending.size < MAX_PENDING) pending.add(log) else false
        }
        if (queued) wake.trySend(Unit) else synchronized(pending) { dropped++ }
    }

    override suspend fun deleteLogById(id: Int) {
        provider.logDao().deleteLogById(id)
    }

    override suspend fun deleteLogs() {
        writeLock.withLock {
            synchronized(pending) { pending.clear() }
            provider.logDao().deleteLogs()
        }
    }

    override suspend fun getLogById(id: Int): Log? {
        return provider.logDao().getLogById(id)
    }

    override suspend fun getAllLogs(): Flow<List<Log>> {
        // A full read includes what is still queued
        writePending()
        return provider.logDao().getAllLogs()
    }

    override suspend fun getLogsAfter(afterId: Int, limit: Int): List<Log> {
        return provider.logDao().getLogsAfter(afterId, limit)
    }

    override fun observeLogIdRange(): Flow<LogIdRange> {
        return provider.logDao().observeLogIdRange()
    }

    override fun observeTopDestinations(uid: Int, limit: Int): Flow<List<LogDestinationCount>> {
        return provider.logDao().observeTopDestinations(uid, limit)
    }

    private suspend fun writeLoop() {
        // A table left by a version without limits is bounded at start, before anyone loads it
        guarded("trim packet logs") { trim(force = true) }
        while (true) {
            wake.receive()
            delay(FLUSH_DELAY_MS)
            guarded("write packet logs") {
                writePending()
                val lost = synchronized(pending) { dropped.also { dropped = 0 } }
                if (lost > 0) Logger.warn("Dropped $lost packet logs: the database fell behind")
                trim(force = false)
            }
        }
    }

    private suspend fun writePending() {
        writeLock.withLock {
            val batch = synchronized(pending) { ArrayList(pending).also { pending.clear() } }
            if (batch.isNotEmpty()) {
                provider.logDao().insertLogs(batch)
                insertedSinceTrim += batch.size
            }
        }
    }

    private suspend fun trim(force: Boolean) {
        val now = System.currentTimeMillis()
        val byAge = force || now - lastAgeTrim >= AGE_TRIM_INTERVAL_MS
        if (!byAge && insertedSinceTrim < TRIM_SLACK) return
        insertedSinceTrim = 0
        if (byAge) lastAgeTrim = now
        val dao = provider.logDao()
        val range = dao.getLogIdRange()
        val first = range.firstId ?: return
        val last = range.lastId ?: return
        // Ids are given in insert order, so the newest MAX_LOGS entries are the ids above last - MAX_LOGS
        var keepFrom = last - AppConstants.DatabaseConstants.MAX_LOGS + 1
        if (byAge) {
            val young = dao.getFirstLogIdSince(now - AppConstants.DatabaseConstants.MAX_LOG_AGE_MS) ?: (last + 1)
            keepFrom = maxOf(keepFrom, young)
        }
        var from = first
        var deleted = 0
        while (from < keepFrom) {
            val to = minOf(keepFrom, from + DELETE_CHUNK)
            deleted += dao.deleteLogsBefore(to)
            from = to
        }
        if (deleted > 0) Logger.debug { "[Logs] Trimmed packet logs deleted=$deleted keepFrom=$keepFrom last=$last" }
    }

    private suspend fun guarded(what: String, block: suspend () -> Unit) {
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Logger.error("Failed to $what: ${e.message}", e)
        }
    }

    private companion object {
        const val FLUSH_DELAY_MS = 1_000L
        const val MAX_PENDING = 10_000
        const val TRIM_SLACK = 1_000
        const val DELETE_CHUNK = 5_000
        const val AGE_TRIM_INTERVAL_MS = 60 * 60 * 1000L
    }
}
