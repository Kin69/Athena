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

package com.kin.athena.service.shizuku

import android.content.Context
import androidx.hilt.work.HiltWorker
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.kin.athena.core.logging.Logger
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Every 15 minutes while the Shizuku firewall is wanted: reads the chain back and applies the app list again if the
 * kernel lost it (a system_server restart clears it without restarting Athena) or another app turned the chain off,
 * and checks Private DNS filtering.
 */
@HiltWorker
class ShizukuCheckWorker @AssistedInject constructor(
    @Assisted context: Context,
    @Assisted params: WorkerParameters,
    private val controller: ShizukuFirewallController,
    private val privateDns: PrivateDnsController
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        // A process started for this job gets Shizuku's binder shortly after it starts
        withTimeoutOrNull(BINDER_WAIT_MS) {
            while (!controller.hasShizuku()) delay(500)
        }
        val ticket = controller.requestReconcile(ShizukuFirewallController.REASON_PERIODIC)
        withTimeoutOrNull(RECONCILE_WAIT_MS) { controller.awaitReconcile(ticket) }
            ?: Logger.warn("[Shizuku] periodic check did not finish within $RECONCILE_WAIT_MS ms")
        // With the user service bound or not by now: without it a strict Private DNS hostname goes to Automatic. Awaited,
        // as the process may be frozen right after the work ends
        withTimeoutOrNull(RECONCILE_WAIT_MS) { privateDns.runNow(PrivateDnsController.REASON_PERIODIC) }
            ?: Logger.warn("[PrivateDns] periodic check did not finish within $RECONCILE_WAIT_MS ms")
        return Result.success()
    }

    private companion object {
        const val BINDER_WAIT_MS = 10_000L
        const val RECONCILE_WAIT_MS = 60_000L
    }
}
