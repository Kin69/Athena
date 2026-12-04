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

package com.kin.athena.service.root.nflog

import android.content.Context
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.RootShell
import com.kin.athena.core.utils.isFailure
import com.kin.athena.core.utils.constants.AppConstants
import com.kin.athena.core.utils.extensions.resolveIpToHostname
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.model.Log
import com.kin.athena.domain.usecase.log.LogUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.firewall.model.FirewallResult
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.io.IOException
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class NflogManager @Inject constructor(
    @ApplicationContext private val context: Context,
    private val preferencesUseCases: PreferencesUseCases,
    private val logUseCases: LogUseCases
) {
    private val nflogPath = context.applicationInfo.nativeLibraryDir + "/libnflog.so"
    private val pidFile = File(context.filesDir, "nflog.pid").absolutePath
    private val lock = Mutex()
    private var process: Process? = null
    private var wanted = false
    private var attempts = 0

    suspend fun start(packages: List<Application>, bypassSettings: Boolean = false) {
        preferencesUseCases.loadSettings.execute().fold(
            ifSuccess = { settings ->
                Logger.debug { "[Root] NFLOG start: logs=${settings.logs} bypassSettings=$bypassSettings apps=${packages.size}" }
                if (settings.logs || bypassSettings) {
                    lock.withLock {
                        wanted = true
                        attempts = 0
                        launchLog(packages, settings.PID)
                    }
                }
            }
        )
    }

    // nflog runs in its own su process, so it never holds the root shell
    private suspend fun launchLog(packages: List<Application>, oldPid: Int = 0) {
        if (process?.let { isRunning(it) } == true) return
        killOwn(oldPid)
        val nflog = try {
            ProcessBuilder("su", "-c", "exec $nflogPath -group $GROUP -pidfile $pidFile").redirectErrorStream(true).start()
        } catch (e: IOException) {
            Logger.error("Failed to start nflog: ${e.message}")
            return
        }
        process = nflog
        CoroutineScope(Dispatchers.IO).launch { read(nflog, packages) }
    }

    private suspend fun read(nflog: Process, packages: List<Application>) {
        try {
            nflog.inputStream.bufferedReader().forEachLine { line ->
                if (line.startsWith("PKT")) extractPacketInfo(line, packages) else Logger.debug { "[Root] nflog: $line" }
            }
        } catch (ignored: IOException) {
        }
        val retry = lock.withLock {
            if (process !== nflog) return
            process = null
            wanted && attempts++ < MAX_ATTEMPTS
        }
        // Group 58 can still be held by an nflog of an earlier run: a few tries, then logs stay off
        if (!retry) {
            Logger.warn("NflogManager: nflog ended, connection logs are off")
            return
        }
        delay(1000L * attempts)
        lock.withLock { if (wanted && process == null) launchLog(packages) }
    }

    suspend fun stop() {
        lock.withLock {
            Logger.debug { "[Root] NFLOG stop running=${process != null}" }
            wanted = false
            process?.destroy()
            process = null
            // Without root this would ask again; the closed pipe ends nflog at its next write
            if (!RootShell.access.value.isFailure()) killOwn()
        }
    }

    // Only our own binary: a pid from an earlier boot can be any process by now
    private suspend fun killOwn(oldPid: Int = 0) {
        val own = "case \"\$(tr '\\000' ' ' 2>/dev/null < /proc/\$p/cmdline)\" in *${context.packageName}*/libnflog.so*) kill \$p;; esac"
        RootShell.run("p=\$(cat $pidFile 2>/dev/null); [ -n \"\$p\" ] && { $own; }; rm -f $pidFile")
        if (oldPid != 0) {
            RootShell.run("p=$oldPid; $own")
            preferencesUseCases.updateSettings.execute { it.copy(PID = 0) }
        }
    }

    private fun isRunning(process: Process) = try {
        process.exitValue(); false
    } catch (e: IllegalThreadStateException) {
        true
    }

    fun extractPacketInfo(outputLine: String, packages: List<Application>) {
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val line = outputLine.split(" ")

                val wordsToRemove = listOf("TIME:", "UID:", "SIP:", "SPT:", "DIP:", "DPT:")

                val filteredLine = line.map { word ->
                    wordsToRemove.fold(word) { acc, prefix ->
                        if (acc.startsWith(prefix)) acc.removePrefix(prefix) else acc
                    }
                }
                val finalLine = filteredLine.drop(2)

                val uid = finalLine[0].toInt()
                val application = packages.firstOrNull { it.uid == uid }
                val log = Log(
                    packageID = uid,
                    destinationIP = finalLine[4],
                    destinationPort = finalLine[5],
                    packetStatus = if (application?.cellularAccess != false && application?.internetAccess != false) FirewallResult.ACCEPT else FirewallResult.DROP,
                    sourceIP = finalLine[2],
                    sourcePort = finalLine[3],
                    protocol = finalLine[1],
                    destinationAddress = finalLine[4].resolveIpToHostname()
                )

                saveLog(log)

            } catch (e: Exception) {
                Logger.error("Error extracting packet $outputLine ${e.stackTraceToString()}")
            }
        }
    }

    fun saveLog(log: Log) {
        CoroutineScope(Dispatchers.IO).launch {
            logUseCases.addLog.execute(log)
        }
    }

    private companion object {
        const val GROUP = AppConstants.NetworkConstants.NFLOG_GROUP_ID
        const val MAX_ATTEMPTS = 3
    }
}
