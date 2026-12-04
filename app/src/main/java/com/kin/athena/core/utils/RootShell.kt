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

package com.kin.athena.core.utils

import com.kin.athena.core.logging.Logger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.UUID
import java.util.concurrent.TimeUnit

enum class RootAccess { UNKNOWN, GRANTED, DENIED, MISSING, TIMEOUT }

fun RootAccess.isFailure() = this == RootAccess.DENIED || this == RootAccess.MISSING || this == RootAccess.TIMEOUT

object RootShell {
    private const val GRANT_TIMEOUT_S = 60L
    private const val COMMAND_TIMEOUT_S = 30L

    private val lock = Mutex()
    private var shell: Shell? = null

    private val _access = MutableStateFlow(RootAccess.UNKNOWN)
    val access: StateFlow<RootAccess> = _access.asStateFlow()

    suspend fun check(): RootAccess = withContext(Dispatchers.IO) {
        lock.withLock {
            open()
            _access.value
        }
    }

    suspend fun run(command: String, timeoutSeconds: Long = COMMAND_TIMEOUT_S): Shell.Command.Result = withContext(Dispatchers.IO) {
        lock.withLock {
            val su = open() ?: return@withLock failed(command)
            val result = su.run(command) {
                timeout = Shell.Timeout(timeoutSeconds, TimeUnit.SECONDS)
                notify = false
            }
            if (result.exitCode == Shell.Command.Status.TIMEOUT || result.exitCode == Shell.Command.Status.TERMINATED) {
                // Its output would mix into the next command
                Logger.warn("RootShell: '$command' ended with ${result.exitCode}, starting a new shell next time")
                drop()
            } else if (!result.isSuccess) {
                Logger.warn("RootShell: '$command' failed (${result.exitCode}): ${result.stderr()}")
            }
            result
        }
    }

    suspend fun close() = withContext(Dispatchers.IO) {
        lock.withLock { drop() }
    }

    // The global mount namespace, so a mount (the hosts file) is seen by netd and every app.
    // A su without --mount-master gets one more try without it
    private fun open(): Shell? {
        shell?.takeIf { it.isAlive() }?.let { return it }
        drop()
        open("su --mount-master")?.let { return it }
        if (_access.value != RootAccess.DENIED) return null
        return open("su")
    }

    // A Magisk prompt can stay up to 60 s; a denial makes su exit at once
    private fun open(command: String): Shell? {
        val su = try {
            Shell(command)
        } catch (e: Shell.NotFoundException) {
            Logger.warn("RootShell: su not found: ${e.cause?.message}")
            _access.value = RootAccess.MISSING
            return null
        }
        val result = su.run("id -u") {
            timeout = Shell.Timeout(GRANT_TIMEOUT_S, TimeUnit.SECONDS)
            notify = false
        }
        _access.value = when {
            result.isSuccess && result.stdout().trim() == "0" -> RootAccess.GRANTED
            result.exitCode == Shell.Command.Status.TIMEOUT -> RootAccess.TIMEOUT
            else -> RootAccess.DENIED
        }
        Logger.info("RootShell: $command: root ${_access.value}")
        if (_access.value != RootAccess.GRANTED) {
            su.kill()
            return null
        }
        shell = su
        return su
    }

    private fun drop() {
        shell?.kill()
        shell = null
    }

    private fun failed(command: String) = Shell.Command.Result.create(
        UUID.randomUUID(), command, emptyList(), listOf("root ${_access.value}"), emptyList(),
        Shell.Command.Status.NOT_EXECUTABLE, System.currentTimeMillis()
    )
}
