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
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.manager.FirewallMode
import com.kin.athena.service.utils.manager.NetworkSpeedManager
import com.kin.athena.service.utils.manager.StartSource
import com.kin.athena.service.utils.manager.VpnManager
import dagger.hilt.android.AndroidEntryPoint
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import com.kin.athena.service.shizuku.PrivateDnsController
import javax.inject.Inject

/**
 * Starts the firewall after a reboot (BOOT_COMPLETED, if "start on boot" is on) and after an update of Athena
 * (MY_PACKAGE_REPLACED, if it was running before). Both broadcasts allow a foreground service start from the
 * background, so the start is sent inside the receiver's window (goAsync), with startForegroundService on every API.
 * Always-on VPN does not need this: the system starts the VPN itself at unlock and after an update.
 */
@AndroidEntryPoint
class BootReceiver : BroadcastReceiver() {

    @Inject
    lateinit var firewallManager: FirewallManager

    @Inject
    lateinit var preferencesUseCases: PreferencesUseCases

    @Inject
    lateinit var privateDnsController: PrivateDnsController

    @Inject
    @ApplicationContext
    lateinit var context: Context

    override fun onReceive(context: Context, intent: Intent) {
        Logger.debug { "[Boot] Received ${intent.action} (SDK ${Build.VERSION.SDK_INT})" }
        val source = when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED -> StartSource.BOOT
            Intent.ACTION_MY_PACKAGE_REPLACED -> StartSource.UPDATE
            else -> return
        }
        // Keeps the broadcast, and with it the exemption from the background start limits, until the start is sent
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val settings = withTimeoutOrNull(SETTINGS_TIMEOUT_MS) {
                    preferencesUseCases.loadSettings.execute().fold(
                        ifSuccess = { it },
                        ifFailure = {
                            Logger.error("Failed to load settings on ${source.tag}: ${it.message}")
                            null
                        }
                    )
                }
                if (settings == null) {
                    Logger.warn("Firewall not started on ${source.tag}: settings could not be read")
                    return@launch
                }
                // Shizuku does not survive a reboot: a strict Private DNS hostname of Athena's goes to Automatic until
                // the watchdog in Shizuku's user service runs again
                if (source == StartSource.BOOT) withTimeoutOrNull(PRIVATE_DNS_TIMEOUT_MS) { privateDnsController.runNow(PrivateDnsController.REASON_BOOT) }
                start(settings, source)
                // The run state is saved before the broadcast ends and the process may be frozen
                firewallManager.awaitRunningSaved()
                if (source == StartSource.BOOT && settings.networkSpeedMonitor) {
                    NetworkSpeedManager.start(this@BootReceiver.context)
                    Logger.info("Network speed monitor started on boot")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error("Firewall start on ${source.tag} failed: ${e.message}", e)
            } finally {
                pending.finish()
            }
        }
    }

    private fun start(settings: Settings, source: StartSource) {
        val mode = when {
            settings.useRootMode == true -> FirewallMode.ROOT
            settings.useShizukuMode == true -> FirewallMode.SHIZUKU
            else -> FirewallMode.VPN
        }
        val alwaysOn = if (mode == FirewallMode.VPN) firewallManager.isAlwaysOnApp() else false
        Logger.debug {
            "[Boot] source=${source.tag} startOnBoot=${settings.startOnBoot} mode=$mode wasOn=${settings.firewallRunning} " +
                "unknown=${settings.firewallRunningUnknown} " +
                "alwaysOn=${alwaysOn ?: "unknown"} speedMonitor=${settings.networkSpeedMonitor}"
        }
        // Boot follows "start on boot"; an update restores the state from before it. Root mode reads 1.80's from the kernel.
        val resume = source == StartSource.UPDATE && mode == FirewallMode.ROOT && settings.firewallRunningUnknown
        val wanted = when (source) {
            StartSource.BOOT -> settings.startOnBoot
            else -> settings.firewallRunning || alwaysOn == true || resume
        }
        if (!wanted) {
            Logger.debug { "[Boot] start source=${source.tag} result=${if (source == StartSource.BOOT) "start-on-boot-off" else "was-off"}" }
            return
        }
        when (mode) {
            // Shizuku is not running after a reboot, and the VPN must not stand in for it
            FirewallMode.SHIZUKU -> Logger.debug { "[Boot] start source=${source.tag} result=skipped-shizuku" }
            FirewallMode.ROOT -> {
                firewallManager.setFirewallMode(FirewallMode.ROOT)
                val started = if (resume) firewallManager.resumeRoot(source) else firewallManager.startFirewall(source)
                Logger.debug { "[Boot] start source=${source.tag} mode=root resume=$resume result=${if (started) "requested" else "refused"}" }
            }
            FirewallMode.VPN -> {
                // At boot the system starts an Always-on VPN itself, at unlock. A second start would be harmless (the
                // client ignores it); skipping it avoids the race. The setting is readable up to Android 11 only.
                if (source == StartSource.BOOT && alwaysOn == true) {
                    Logger.debug { "[Boot] start source=${source.tag} result=skipped-always-on" }
                    return
                }
                firewallManager.vpnStartedBy()?.let {
                    Logger.debug { "[Boot] start source=${source.tag} result=already-running (started by ${it.tag})" }
                    return
                }
                // VpnService.prepare() would take the VPN over from the other app
                if (firewallManager.isOtherVpnActive()) {
                    Logger.warn("Firewall not started on ${source.tag}: another VPN is active")
                    Logger.debug { "[Boot] start source=${source.tag} result=foreign-vpn" }
                    return
                }
                if (!VpnManager.permissionChecker(context)) {
                    Logger.warn("Firewall not started on ${source.tag}: no VPN permission")
                    Logger.debug { "[Boot] start source=${source.tag} result=no-consent" }
                    return
                }
                firewallManager.setFirewallMode(FirewallMode.VPN)
                val started = firewallManager.startFirewall(source)
                Logger.debug { "[Boot] start source=${source.tag} mode=vpn result=${if (started) "requested" else "refused"}" }
            }
        }
    }

    private companion object {
        // Within the broadcast's window: the start must be sent while the boot or update exemption lasts
        const val SETTINGS_TIMEOUT_MS = 8_000L
        const val PRIVATE_DNS_TIMEOUT_MS = 3_000L
    }
}
