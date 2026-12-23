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

package com.kin.athena.service.root

import android.content.Context
import android.os.Process
import android.os.SystemClock
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.RootShell
import com.kin.athena.presentation.screens.settings.subSettings.dns.root.HostsManager
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.io.IOException
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Android tells no app that it is being uninstalled, and kills all its processes. While root mode's rules may be in
 * the kernel, a small root script outside Athena's processes (res/raw/root_watch.sh) removes them, the hosts mount and
 * Athena's root files once Athena's data is gone: an uninstall or Clear storage. An update keeps the data.
 */
@Singleton
class RootWatch @Inject constructor(@ApplicationContext private val context: Context) {

    // In Athena's device-protected data: deleted with it, kept by updates, readable before the first unlock
    private val marker = File(context.createDeviceProtectedStorageContext().filesDir, "root-rules")
    private val lock = Mutex()
    // Started by this process; one of an earlier process or version is replaced
    private var started = false
    private var failures = 0
    private var retryAt = 0L

    /** Starts the watcher once per process, and again when [recheck] finds it gone. Never throws. */
    suspend fun arm(recheck: Boolean) = lock.withLock {
        if (started && (!recheck || alive())) return@withLock
        // One that did not start is not tried again at every rule change
        if (!started && SystemClock.elapsedRealtime() < retryAt) return@withLock
        started = start()
        if (started) {
            failures = 0
        } else {
            failures++
            retryAt = SystemClock.elapsedRealtime() + (RETRY_MS shl (failures - 1).coerceAtMost(MAX_BACKOFF_SHIFT))
        }
    }

    private suspend fun start(): Boolean {
        try {
            marker.parentFile?.mkdirs()
            marker.createNewFile()
        } catch (e: IOException) {
            Logger.error("RootWatch: marker not written: ${e.message}")
            return false
        }
        val script = try {
            context.resources.openRawResource(R.raw.root_watch).bufferedReader().use { it.readText() }
        } catch (e: Exception) {
            Logger.error("RootWatch: script not readable: ${e.message}")
            return false
        }
        if (!kill()) return false
        val uid = Process.myUid()
        // A new file, so a running sh keeps reading the old one; started with none of this shell's pipes
        val result = RootShell.run(
            "mkdir -p $DIR && chmod 700 $DIR && cat > $SCRIPT.new <<'ATHENA_WATCH' && chmod 700 $SCRIPT.new && mv -f $SCRIPT.new $SCRIPT\n" +
                script.trimEnd('\n') + "\nATHENA_WATCH\n" +
                "setsid sh $SCRIPT ${context.packageName} ${uid % PER_USER} ${uid / PER_USER} ${marker.path} $DIR " +
                "</dev/null >/dev/null 2>&1 &"
        )
        if (!result.isSuccess) {
            Logger.warn("RootWatch: not started (${result.exitCode}): ${result.stderr()}")
            return false
        }
        repeat(START_CHECKS) {
            if (alive()) {
                Logger.info("RootWatch: watching ${context.packageName} ($uid)")
                return true
            }
            delay(START_DELAY_MS)
        }
        Logger.warn("RootWatch: started but not running")
        return false
    }

    /** Stops the watcher before Athena's own rules are removed, then deletes the marker. False if it still runs. */
    suspend fun disarm(): Boolean = lock.withLock {
        if (!kill()) return@withLock false
        started = false
        failures = 0
        retryAt = 0L
        // The pid file first: a watcher process that outlived the kill then never acts on the missing marker
        RootShell.run("rm -f $SCRIPT $PID; rmdir $DIR 2>/dev/null; true")
        marker.delete()
        true
    }

    /** A marker left by an earlier boot, when nothing of root mode can be in the kernel; no root needed. */
    fun forget() {
        if (!started && marker.exists()) marker.delete()
    }

    private suspend fun alive(): Boolean =
        RootShell.run("p=\$(cat $PID 2>/dev/null); [ -n \"\$p\" ] && $OWN").isSuccess

    // Only our own script: the pid file can be from an earlier boot. The script, its subshell and its inotifyd are
    // one process group (setsid); they are found by their group and name in /proc
    private suspend fun kill(): Boolean {
        // A subshell: exit must not end the root shell
        val result = RootShell.run(
            "(p=\$(cat $PID 2>/dev/null); [ -n \"\$p\" ] && $OWN || exit 0; " +
                "grp() { for s in /proc/[0-9]*/stat; do read -r q c x y g z < \$s 2>/dev/null && [ \"\$g\" = \"\$p\" ] && " +
                "case \$c in '(sh)' | '(inotifyd)' | '(watch.ev)') echo \$q;; esac; done; }; " +
                "kill -TERM \$(grp) 2>/dev/null; for i in 1 2 3 4 5 6 7 8 9 10; do [ -z \"\$(grp)\" ] && exit 0; sleep 0.1; done; " +
                "kill -KILL \$(grp) 2>/dev/null; sleep 0.1; [ -z \"\$(grp)\" ])"
        )
        if (!result.isSuccess) Logger.warn("RootWatch: the watcher could not be stopped (${result.exitCode})")
        return result.isSuccess
    }

    private companion object {
        const val DIR = HostsManager.DIR
        const val SCRIPT = "$DIR/watch.sh"
        const val PID = "$DIR/watch.pid"
        // True while $p is this script
        const val OWN = "case \"\$(tr '\\000' ' ' < /proc/\$p/cmdline 2>/dev/null)\" in *\" $SCRIPT \"*) true;; *) false;; esac"
        const val PER_USER = 100_000
        const val START_CHECKS = 10
        const val START_DELAY_MS = 100L
        // 1 min, doubled up to 32 min
        const val RETRY_MS = 60_000L
        const val MAX_BACKOFF_SHIFT = 5
    }
}
