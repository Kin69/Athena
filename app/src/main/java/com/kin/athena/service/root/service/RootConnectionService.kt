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

package com.kin.athena.service.root.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.annotation.RequiresApi
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.extensions.refreshUpdatedApplication
import com.kin.athena.domain.model.PackageChange
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.exitIfRestrictedBackup
import com.kin.athena.service.root.RootFirewall
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.manager.StartSource
import com.kin.athena.service.utils.notifications.showInstallNotification
import com.kin.athena.service.utils.notifications.showStartNotification
import com.kin.athena.service.utils.notifications.startForegroundForStart
import com.kin.athena.service.utils.receiver.AppChangeCallback
import com.kin.athena.service.utils.receiver.AppChangeReceiver
import com.kin.athena.service.vpn.network.util.NetworkConstants
import dagger.hilt.android.AndroidEntryPoint
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch
import javax.inject.Inject

// Root mode's foreground service: the notification and the package events. The rules live in the kernel and are
// RootFirewall's; this service starting, stopping or dying never changes them.
@AndroidEntryPoint
class RootConnectionService : Service(), CoroutineScope by CoroutineScope(Dispatchers.IO), AppChangeCallback {

    @Inject lateinit var rootFirewall: RootFirewall
    @Inject lateinit var applicationUseCases: ApplicationUseCases
    @Inject lateinit var preferencesUseCases: PreferencesUseCases
    @Inject lateinit var firewallManager: FirewallManager
    @Inject @ApplicationContext lateinit var appContext: Context

    private val appChangeReceiver: AppChangeReceiver = AppChangeReceiver(this)
    private var registered = false
    private var notificationJob: Job? = null

    override fun onCreate() {
        if (exitIfRestrictedBackup()) return
        super.onCreate()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Logger.debug { "[Root] onStartCommand action=${intent?.action} flags=$flags startId=$startId" }
        // Started by startForegroundService (boot, update, or a refused background start): foreground at once, the
        // rules notification (same id) replaces it
        if (intent?.getBooleanExtra(NetworkConstants.EXTRA_START_FOREGROUND, false) == true) {
            startForegroundForStart()
            Logger.debug { "[Root] start source=${intent.getStringExtra(NetworkConstants.EXTRA_START_SOURCE)} in the foreground" }
        }
        when (intent?.action) {
            NetworkConstants.ACTION_START_ROOT -> {
                rootFirewall.start()
                follow()
            }
            NetworkConstants.ACTION_STOP_ROOT -> {
                rootFirewall.stop()
                stopSelf()
                return START_NOT_STICKY
            }
            // Restarted after process death, or resumed after an update from 1.80: the kernel kept the rules, Settings
            // (or for 1.80 the rules themselves) say whether they stay
            null -> launch {
                rootFirewall.attach()
                rootFirewall.awaitIdle()
                val settings = preferencesUseCases.loadSettings.execute().fold(ifSuccess = { it }, ifFailure = { null })
                if (settings?.useRootMode == true && settings.firewallRunning) follow() else stopSelf()
            }
            // A button of an install notification posted by an older version: the buttons now go to
            // InstallActionReceiver, which starts no service
            else -> Logger.debug { "[Root] Ignoring ${intent.action}" }
        }
        return START_STICKY
    }

    // Package events and the notification while root mode is on
    @Synchronized
    private fun follow() {
        if (!registered) {
            appChangeReceiver.register(this)
            registered = true
        }
        if (notificationJob != null) return
        notificationJob = launch {
            var foreground = true
            applicationUseCases.observeAccessRows.execute().distinctUntilChanged().collectLatest {
                if (!foreground) delay(NOTIFICATION_DELAY_MS)
                val apps = applicationUseCases.getApplications.execute().fold(ifSuccess = { it }, ifFailure = { return@collectLatest })
                try {
                    showStartNotification(apps, preferencesUseCases, context = if (foreground) null else appContext)
                } catch (e: Exception) {
                    Logger.error("Failed to show the root notification: ${e.message}")
                }
                foreground = false
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        // The rules live in the kernel: a destroyed service does not turn the firewall off
        Logger.debug { "[Root] Service destroyed" }
        if (registered) appChangeReceiver.unregister(this)
        registered = false
        cancel()
        super.onDestroy()
    }

    companion object {
        /**
         * Starts the root firewall for [source]. From the background (boot, update) a plain startService is refused with
         * an IllegalStateException, so this goes through FirewallManager.startFirewallService.
         */
        fun start(context: Context, source: StartSource): Boolean {
            val intent = Intent(context, RootConnectionService::class.java).apply {
                action = NetworkConstants.ACTION_START_ROOT
            }
            return FirewallManager.startFirewallService(context, intent, source).also {
                Logger.debug { "[Root] start source=${source.tag} result=${if (it) "requested" else "refused"}" }
            }
        }

        /**
         * Starts the service for [source] without turning the firewall on: it keeps the rules it finds, as after process
         * death. For an update from 1.80, whose rules say whether it ran.
         */
        fun resume(context: Context, source: StartSource): Boolean {
            return FirewallManager.startFirewallService(context, Intent(context, RootConnectionService::class.java), source).also {
                Logger.debug { "[Root] resume source=${source.tag} result=${if (it) "requested" else "refused"}" }
            }
        }

        private const val NOTIFICATION_DELAY_MS = 1000L
    }

    @RequiresApi(Build.VERSION_CODES.M)
    override fun onAppInstalled(packageName: String?) {
        Logger.debug { "[Pkg] Installed $packageName, showing the install notification (root mode)" }
        launch {
            packageName?.let {
                showInstallNotification(
                    it,
                    applicationUseCases,
                    preferencesUseCases,
                    firewallManager,
                )
            }
            // Also a reinstall whose row is kept: its new uid needs the rule
            rootFirewall.updateRules(null)
        }
    }

    override fun onAppUninstalled(packageName: String?, dataRemoved: Boolean) {
        // The freed uid loses its rule
        packageName?.let { pkg ->
            launch {
                applicationUseCases.handlePackageChange.execute(PackageChange.Removed(pkg, dataRemoved)).fold(
                    ifSuccess = { row -> Logger.debug { "[Pkg] Removed $pkg dataRemoved=$dataRemoved row=${if (row == null) "deleted" else "kept"} by=root" } },
                    ifFailure = { Logger.error("Failed to remove application $pkg: ${it.message}") }
                )
                rootFirewall.updateRules(null)
            }
        }
    }

    override fun onAppUpdated(packageName: String?) {
        // Same uid and rules, and no install notification
        packageName?.let { pkg ->
            launch { appContext.packageManager.refreshUpdatedApplication(pkg, applicationUseCases, by = "root") }
        }
    }
}
