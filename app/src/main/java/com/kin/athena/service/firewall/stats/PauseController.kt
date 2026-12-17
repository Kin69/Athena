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

import com.kin.athena.core.logging.Logger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import javax.inject.Inject
import javax.inject.Singleton

/**
 * "Pause filtering" of the service notification: while paused the VPN firewall blocks no domain (the lists of
 * Filtering and the user's blocklist). The app and IP rules still apply, the tunnel keeps running. Ends by itself at
 * [pausedUntil], or with [resume].
 */
@Singleton
class PauseController @Inject constructor() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var timer: Job? = null
    private val _pausedUntil = MutableStateFlow(0L)

    /** The wall-clock time the pause ends, or 0 when not paused. */
    val pausedUntil: StateFlow<Long> = _pausedUntil.asStateFlow()

    val isPaused: Boolean get() = _pausedUntil.value > System.currentTimeMillis()

    @Synchronized
    fun pause(durationMs: Long = PAUSE_MS) {
        val until = System.currentTimeMillis() + durationMs
        Logger.info("Filtering paused for ${durationMs / 1000} s")
        timer?.cancel()
        _pausedUntil.value = until
        timer = scope.launch {
            delay(durationMs)
            end("time is up")
        }
    }

    @Synchronized
    fun resume() {
        timer?.cancel()
        end("resumed")
    }

    @Synchronized
    private fun end(why: String) {
        if (_pausedUntil.value == 0L) return
        Logger.info("Filtering pause ended: $why")
        _pausedUntil.value = 0L
    }

    companion object {
        const val PAUSE_MS = 5 * 60_000L
    }
}
