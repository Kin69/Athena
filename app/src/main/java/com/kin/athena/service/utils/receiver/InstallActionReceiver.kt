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
import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import com.kin.athena.domain.model.AccessType
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.service.firewall.utils.FirewallStatus
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.notifications.postInstallNotification
import com.kin.athena.service.vpn.network.util.NetworkConstants
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * The Wi-Fi and mobile buttons of the "new app installed" notification. Sets the access the button shows, applies it
 * through the firewall that runs, whatever its mode, and refreshes the notification from the saved row. Starts no
 * service.
 */
@AndroidEntryPoint
class InstallActionReceiver : BroadcastReceiver() {

    @Inject
    lateinit var applicationUseCases: ApplicationUseCases

    @Inject
    lateinit var firewallManager: FirewallManager

    override fun onReceive(context: Context, intent: Intent) {
        val packageName = intent.data?.schemeSpecificPart
        val accessType = when (intent.action) {
            NetworkConstants.ACTION_TOGGLE_WIFI -> AccessType.WIFI
            NetworkConstants.ACTION_TOGGLE_CELLURAL -> AccessType.CELLULAR
            else -> null
        }
        if (packageName == null || accessType == null || !intent.hasExtra(NetworkConstants.EXTRA_ALLOWED)) {
            Logger.warn("Ignoring install notification action ${intent.action} for $packageName")
            return
        }
        val allowed = intent.getBooleanExtra(NetworkConstants.EXTRA_ALLOWED, true)
        // A double tap: the first tap refreshes the notification within milliseconds, so the second one lands on the
        // new button, which sets the opposite state
        val key = "$packageName/$accessType"
        val now = SystemClock.uptimeMillis()
        val previous = lastSet[key]
        if (previous != null && previous.first != allowed && now - previous.second < DOUBLE_TAP_MS) {
            Logger.debug { "[Rules] Notification set $accessType allowed=$allowed $packageName ignored: ${now - previous.second} ms after allowed=${previous.first}" }
            return
        }
        lastSet[key] = allowed to now
        // Keeps the process alive until the change is saved and applied
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                applicationUseCases.setNetworkAccess.execute(packageName, accessType, allowed).fold(
                    ifSuccess = { app ->
                        val status = firewallManager.rulesLoaded.value
                        Logger.debug {
                            "[Rules] Notification set $accessType allowed=$allowed $packageName uid=${app.uid}: " +
                                "wifi=${app.internetAccess} cell=${app.cellularAccess} firewall=${status.name()}"
                        }
                        // As for a change in the app list: with the firewall off the next start loads the saved row
                        if (status == FirewallStatus.ONLINE) {
                            firewallManager.updateFirewallRules(app)
                        } else {
                            Logger.debug { "[Rules] Firewall not online, rules for $packageName apply on next start" }
                        }
                        context.postInstallNotification(app)
                    },
                    ifFailure = { Logger.error("Failed to set $accessType access for $packageName: ${it.message}") }
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error("Install notification action for $packageName failed: ${e.message}", e)
            } finally {
                pending.finish()
            }
        }
    }

    private companion object {
        // A second tap on the same app and network this soon after the first, asking for the opposite state, is a
        // double tap
        const val DOUBLE_TAP_MS = 1_000L

        // "package/network" -> the state the last tap set and its uptime. Only touched in onReceive, on the main thread.
        val lastSet = HashMap<String, Pair<Boolean, Long>>()
    }
}
