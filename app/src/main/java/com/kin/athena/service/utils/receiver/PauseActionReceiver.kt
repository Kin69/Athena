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
import com.kin.athena.service.firewall.stats.PauseController
import com.kin.athena.service.vpn.network.util.NetworkConstants
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

/**
 * The Pause and Resume buttons of the VPN firewall's notification. The running service follows [PauseController] and
 * updates its notification. Starts no service.
 */
@AndroidEntryPoint
class PauseActionReceiver : BroadcastReceiver() {

    @Inject
    lateinit var pauseController: PauseController

    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            NetworkConstants.ACTION_PAUSE_FIREWALL -> pauseController.pause()
            NetworkConstants.ACTION_RESUME_FIREWALL -> pauseController.resume()
            else -> Logger.warn("Ignoring firewall notification action ${intent.action}")
        }
    }
}
