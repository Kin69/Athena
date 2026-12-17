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
import com.kin.athena.domain.model.showsNotificationButtons
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.firewall.stats.PauseController
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.vpn.network.util.NetworkConstants
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * The buttons of the VPN firewall's notification: Pause filtering and Resume (the running service follows
 * [PauseController] and updates its notification), and Stop firewall, as the shield on the home screen turns it off.
 * Starts no service.
 */
@AndroidEntryPoint
class FirewallActionReceiver : BroadcastReceiver() {

    @Inject
    lateinit var pauseController: PauseController

    @Inject
    lateinit var firewallManager: FirewallManager

    @Inject
    lateinit var preferencesUseCases: PreferencesUseCases

    override fun onReceive(context: Context, intent: Intent) {
        // Keeps the process alive until the settings are read and the action is done
        val pending = goAsync()
        CoroutineScope(Dispatchers.Main).launch {
            try {
                // A button of a notification posted before the app lock was turned on does nothing
                val allowed = preferencesUseCases.loadSettings.execute().fold(
                    ifSuccess = { it.showsNotificationButtons() },
                    ifFailure = { false }
                )
                if (!allowed) {
                    Logger.warn("Ignoring firewall notification action ${intent.action}: the app lock is on")
                    firewallManager.updateNotification()
                    return@launch
                }
                when (intent.action) {
                    NetworkConstants.ACTION_PAUSE_FIREWALL -> pauseController.pause()
                    NetworkConstants.ACTION_RESUME_FIREWALL -> pauseController.resume()
                    NetworkConstants.ACTION_STOP_FIREWALL -> {
                        Logger.info("Firewall stopped from its notification")
                        firewallManager.stopFirewall()
                    }
                    else -> Logger.warn("Ignoring firewall notification action ${intent.action}")
                }
            } finally {
                pending.finish()
            }
        }
    }
}
