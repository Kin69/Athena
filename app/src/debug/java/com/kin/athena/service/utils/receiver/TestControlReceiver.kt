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

package com.kin.athena.service.utils.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.kin.athena.core.logging.Logger
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * Debug builds only: the adb control of the ad-blocking test, see [TestControl]. Guarded by DUMP in the debug
 * manifest, which the adb shell holds. `am broadcast` prints the JSON answer as the result data.
 */
@AndroidEntryPoint
class TestControlReceiver : BroadcastReceiver() {

    @Inject
    lateinit var testControl: TestControl

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        Logger.debug { "[Test] Received $action" }
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            val answer = try {
                when (action) {
                    ACTION_SET -> testControl.set(
                        lists = intent.getStringExtra("lists"),
                        dnsBlocking = intent.getBooleanExtra("dns", true),
                        vpn = intent.getBooleanExtra("vpn", true),
                        restart = intent.getBooleanExtra("restart", true),
                        download = intent.getBooleanExtra("download", false),
                    )
                    ACTION_STATUS -> testControl.status()
                    ACTION_MARK -> testControl.mark(intent.getStringExtra("text") ?: "")
                    ACTION_CLEAR_LOG -> testControl.clearLog()
                    ACTION_EXPORT_LOG -> testControl.exportLog(
                        name = intent.getStringExtra("name") ?: "dns",
                        csv = intent.getStringExtra("format") == "csv",
                        all = intent.getBooleanExtra("all", false),
                        match = intent.getBooleanExtra("match", true),
                    )
                    else -> TestControl.failure("unknown action $action")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error("Test control $action failed: ${e.message}", e)
                TestControl.failure("${e.javaClass.simpleName}: ${e.message}")
            }
            pending.resultCode = if (answer.optBoolean("ok")) RESULT_OK else RESULT_FAILED
            pending.resultData = answer.toString()
            pending.finish()
        }
    }

    private companion object {
        const val ACTION_SET = "com.kin.athena.test.SET"
        const val ACTION_STATUS = "com.kin.athena.test.STATUS"
        const val ACTION_MARK = "com.kin.athena.test.MARK"
        const val ACTION_CLEAR_LOG = "com.kin.athena.test.CLEAR_LOG"
        const val ACTION_EXPORT_LOG = "com.kin.athena.test.EXPORT_LOG"

        const val RESULT_OK = 1
        const val RESULT_FAILED = 2
    }
}
