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

package com.kin.athena.service.firewall.stats

import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import com.kin.athena.domain.model.BlockStats
import com.kin.athena.domain.repository.BlockStatsRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Counts the requests the firewall blocks today, for the service notification. A request is an app ([uid]) asking for
 * a blocked name or address; the same request again within [REPEAT_MS] (a retry, the A and AAAA query of one name, a
 * TCP SYN sent again) is not counted again, so the number follows what apps tried, not how often they retried.
 * Starts again at local midnight. Saved every [SAVE_MS] while it grows, so a restart keeps the day's count.
 * [record] is called on the tunnel thread.
 */
@Singleton
class BlockCounter @Inject constructor(private val repository: BlockStatsRepository) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    // "uid|target" -> uptime of its last count, the newest last
    private val recent = object : LinkedHashMap<String, Long>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?) = size > MAX_RECENT
    }

    private var day = currentDay()
    private var blocked = 0L
    private var savedAt = 0L
    private val saving = AtomicBoolean(false)

    init {
        scope.launch {
            try {
                val stored = repository.load()
                synchronized(recent) {
                    // Requests counted before the stored count was read are added to it
                    if (stored.day == day) blocked += stored.blocked
                }
                Logger.debug { "[Stats] Blocked today: $blocked (stored day=${stored.day} blocked=${stored.blocked})" }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error("Failed to read the blocked count: ${e.message}")
            }
        }
    }

    /** Counts a request of [uid] for [target] (a domain, or an address and port) that a rule blocked. */
    fun record(uid: Int, target: String) {
        val now = SystemClock.uptimeMillis()
        val save: Boolean
        synchronized(recent) {
            val key = "$uid|$target"
            val last = recent[key]
            if (last != null && now - last < REPEAT_MS) return
            recent[key] = now
            rollOver()
            blocked++
            save = now - savedAt >= SAVE_MS
            if (save) savedAt = now
        }
        if (save) save()
    }

    /** The requests blocked today. */
    fun blockedToday(): Long = synchronized(recent) {
        rollOver()
        blocked
    }

    /** Saves the count now, for a firewall that stops. */
    fun save() {
        if (!saving.compareAndSet(false, true)) return
        scope.launch {
            try {
                val stats = synchronized(recent) { BlockStats(day, blocked) }
                repository.save(stats)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error("Failed to save the blocked count: ${e.message}")
            } finally {
                saving.set(false)
            }
        }
    }

    // Under the lock: a new day starts at 0
    private fun rollOver() {
        val now = currentDay()
        if (now != day) {
            day = now
            blocked = 0
            recent.clear()
        }
    }

    private companion object {
        const val REPEAT_MS = 30_000L
        const val SAVE_MS = 5 * 60_000L
        const val MAX_RECENT = 4_096
        const val DAY_MS = 24 * 60 * 60 * 1000L

        fun currentDay(): Long {
            val now = System.currentTimeMillis()
            return (now + TimeZone.getDefault().getOffset(now)) / DAY_MS
        }
    }
}
