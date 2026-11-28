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

package com.kin.athena.data.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import com.kin.athena.core.logging.Logger
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.isHiltApp
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.manager.FirewallMode
import com.kin.athena.service.utils.manager.FirewallStart
import com.kin.athena.service.utils.manager.NetworkSpeedManager
import com.kin.athena.service.utils.manager.StartSource
import com.kin.athena.service.utils.notifications.showFirewallNotRunningNotification
import com.kin.athena.service.vpn.service.VpnConnectionClient
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Starts the firewall after a reboot (BOOT_COMPLETED, if "start on boot" is on) and after an update of Athena
 * (MY_PACKAGE_REPLACED, if it was running before). Both broadcasts allow a foreground-service start from the
 * background, so the start happens here, inside the receiver's window (goAsync), with startForegroundService on every
 * API. Before, a plain startService from a coroutine crashed on Android 8-11, and the Android 15+ WorkManager detour
 * ran after the window and left the firewall off without a word.
 *
 * Always-on VPN does not need this: the system starts the VPN itself at unlock and after an update.
 *
 * No @AndroidEntryPoint: in a restricted backup process Hilt is not available, so the receiver checks that first.
 */
class BootReceiver : BroadcastReceiver() {

    @EntryPoint
    @InstallIn(SingletonComponent::class)
    interface BootReceiverEntryPoint {
        fun firewallManager(): FirewallManager
        fun preferencesUseCases(): PreferencesUseCases
    }

    override fun onReceive(context: Context, intent: Intent) {
        Logger.debug { "[Boot] Received ${intent.action} (SDK ${Build.VERSION.SDK_INT})" }
        val source = when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED -> StartSource.BOOT
            Intent.ACTION_MY_PACKAGE_REPLACED -> StartSource.UPDATE
            else -> return
        }
        if (!context.isHiltApp()) {
            Logger.warn("Ignoring ${intent.action}: restricted backup process")
            return
        }
        val entryPoint = EntryPointAccessors.fromApplication(context.applicationContext, BootReceiverEntryPoint::class.java)
        val appContext = context.applicationContext
        // Keeps the broadcast, and with it the exemption from the background start limits, until the start is sent
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val settings = withTimeoutOrNull(SETTINGS_TIMEOUT_MS) {
                    entryPoint.preferencesUseCases().loadSettings.execute().fold(
                        ifSuccess = { it },
                        ifFailure = {
                            Logger.error("Failed to load settings on ${source.tag}: ${it.message}")
                            null
                        }
                    )
                }
                if (settings == null) {
                    Logger.debug { "[Boot] start source=${source.tag} result=no-settings" }
                    if (FirewallStart.shouldRun(appContext)) {
                        showFirewallNotRunningNotification(appContext, source, "settings could not be read", FirewallStart.hasVpnConsent(appContext))
                    }
                    return@launch
                }
                start(appContext, entryPoint.firewallManager(), settings, source)
                if (source == StartSource.BOOT && settings.networkSpeedMonitor) {
                    NetworkSpeedManager.start(appContext)
                    Logger.info("Network speed monitor started on boot")
                }
            } catch (e: Exception) {
                Logger.error("Firewall start on ${source.tag} failed: ${e.message}", e)
                showFirewallNotRunningNotification(appContext, source, "${e.javaClass.simpleName}: ${e.message}", FirewallStart.hasVpnConsent(appContext))
            } finally {
                pending.finish()
            }
        }
    }

    private fun start(context: Context, firewallManager: FirewallManager, settings: Settings, source: StartSource) {
        val mode = when {
            settings.useRootMode == true -> FirewallMode.ROOT
            settings.useShizukuMode == true -> FirewallMode.SHIZUKU
            else -> FirewallMode.VPN
        }
        val wasOn = FirewallStart.shouldRun(context)
        val alwaysOn = if (mode == FirewallMode.VPN) FirewallStart.isAlwaysOnApp(context) else false
        Logger.debug {
            "[Boot] source=${source.tag} startOnBoot=${settings.startOnBoot} mode=$mode wasOn=$wasOn alwaysOn=${alwaysOn ?: "unknown"} " +
                "speedMonitor=${settings.networkSpeedMonitor}"
        }
        // Boot follows "start on boot"; an update restores the state from before it
        val wanted = when (source) {
            StartSource.BOOT -> settings.startOnBoot
            else -> wasOn || alwaysOn == true
        }
        if (!wanted) {
            Logger.debug { "[Boot] start source=${source.tag} result=${if (source == StartSource.BOOT) "start-on-boot-off" else "was-off"}" }
            return
        }
        when (mode) {
            FirewallMode.SHIZUKU -> {
                // Shizuku is not running after a reboot, and the VPN must not stand in for it
                Logger.debug { "[Boot] start source=${source.tag} result=skipped-shizuku" }
                if (wasOn) showFirewallNotRunningNotification(context, source, "Shizuku mode needs the app", canStartVpn = false)
            }
            FirewallMode.ROOT -> {
                firewallManager.setFirewallMode(FirewallMode.ROOT)
                val started = firewallManager.startFirewall(source)
                Logger.debug { "[Boot] start source=${source.tag} mode=root result=${if (started) "requested" else "refused"}" }
                if (!started) showFirewallNotRunningNotification(context, source, "Android refused the start", canStartVpn = false)
            }
            FirewallMode.VPN -> {
                // At boot the system starts an Always-on VPN itself (at unlock, before BOOT_COMPLETED). A second start
                // is harmless (the client ignores it), but skipping it keeps the two from racing. Readable up to 11.
                if (source == StartSource.BOOT && alwaysOn == true) {
                    Logger.debug { "[Boot] start source=${source.tag} result=skipped-always-on" }
                    return
                }
                // From 12 on the setting is not readable, but an Always-on start at unlock is usually done by now
                VpnConnectionClient.runningSince?.let {
                    Logger.debug { "[Boot] start source=${source.tag} result=already-running (started by ${it.tag})" }
                    return
                }
                if (!FirewallStart.hasVpnConsent(context)) {
                    Logger.debug { "[Boot] start source=${source.tag} result=no-consent" }
                    showFirewallNotRunningNotification(context, source, "no VPN permission", canStartVpn = false)
                    return
                }
                firewallManager.setFirewallMode(FirewallMode.VPN)
                val started = firewallManager.startFirewall(source)
                Logger.debug { "[Boot] start source=${source.tag} mode=vpn result=${if (started) "requested" else "refused"}" }
                if (!started) showFirewallNotRunningNotification(context, source, "Android refused the start", canStartVpn = true)
            }
        }
    }

    private companion object {
        // Within the broadcast's window: the start must be sent while the boot or update exemption lasts
        const val SETTINGS_TIMEOUT_MS = 8_000L
    }
}
