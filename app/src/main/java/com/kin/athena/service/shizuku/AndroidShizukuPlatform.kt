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
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.extensions.currentApplication
import com.kin.athena.core.utils.extensions.refreshUpdatedApplication
import com.kin.athena.domain.model.PackageChange
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.utils.receiver.AppChangeCallback
import com.kin.athena.service.utils.receiver.AppChangeReceiver
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.util.concurrent.TimeUnit

/**
 * While the Shizuku firewall is active: a package receiver (a new app gets its row with the default access even when
 * no screen of Athena is open; a reinstall gets a new uid), a check every 15 minutes, which catches a
 * system_server restart and another app turning the chain off, and a check when a Wi-Fi network comes or goes, for
 * the Wi-Fi watcher's state.
 */
class AndroidShizukuPlatform(
    private val context: Context,
    private val applicationUseCases: ApplicationUseCases,
    private val preferencesUseCases: PreferencesUseCases,
    private val scope: CoroutineScope
) : ShizukuPlatform, AppChangeCallback {

    /** Set by the module once the controller exists */
    var onPackageChanged: (String) -> Unit = {}
    var onWifiChanged: () -> Unit = {}

    private val receiver = AppChangeReceiver(this)

    private var wifiCallback: ConnectivityManager.NetworkCallback? = null

    override fun setActive(active: Boolean) {
        Logger.debug { "[Shizuku] package receiver and periodic check active=$active" }
        try {
            if (active) receiver.register(context) else receiver.unregister(context)
        } catch (e: Exception) {
            Logger.error("Failed to switch the Shizuku package receiver: ${e.message}", e)
        }
        try {
            val connectivityManager = context.getSystemService(ConnectivityManager::class.java)
            if (active && wifiCallback == null) {
                val callback = object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) = onWifiChanged()
                    override fun onLost(network: Network) = onWifiChanged()
                }
                val request = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build()
                connectivityManager.registerNetworkCallback(request, callback)
                wifiCallback = callback
            } else if (!active) {
                wifiCallback?.let { connectivityManager.unregisterNetworkCallback(it) }
                wifiCallback = null
            }
        } catch (e: Exception) {
            Logger.error("Failed to switch the Shizuku Wi-Fi callback: ${e.message}", e)
        }
        try {
            val workManager = WorkManager.getInstance(context)
            if (active) {
                // The start applies and reads back by itself: the first check is one interval later
                val request = PeriodicWorkRequestBuilder<ShizukuCheckWorker>(CHECK_INTERVAL_MINUTES, TimeUnit.MINUTES)
                    .setInitialDelay(CHECK_INTERVAL_MINUTES, TimeUnit.MINUTES)
                    .build()
                workManager.enqueueUniquePeriodicWork(CHECK_WORK, ExistingPeriodicWorkPolicy.KEEP, request)
            } else {
                workManager.cancelUniqueWork(CHECK_WORK)
            }
        } catch (e: Exception) {
            Logger.error("Failed to switch the Shizuku firewall check: ${e.message}", e)
        }
    }

    override fun onAppInstalled(packageName: String?) {
        packageName ?: return
        scope.launch(Dispatchers.IO) {
            preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { settings ->
                    // The same row the app list's receiver saves, with the access a new app gets
                    context.packageManager.currentApplication(packageName, settings.wiFiDefault, settings.cellularDefault)?.let { app ->
                        applicationUseCases.handlePackageChange.execute(PackageChange.Installed(app)).fold(
                            ifSuccess = {},
                            ifFailure = { Logger.error("Failed to add application $packageName: ${it.message}") }
                        )
                    }
                },
                ifFailure = { Logger.error("Failed to load settings: ${it.message}") }
            )
            onPackageChanged("installed")
        }
    }

    override fun onAppUninstalled(packageName: String?, dataRemoved: Boolean) {
        packageName ?: return
        scope.launch(Dispatchers.IO) {
            applicationUseCases.handlePackageChange.execute(PackageChange.Removed(packageName, dataRemoved)).fold(
                ifSuccess = {},
                ifFailure = { Logger.error("Failed to remove application $packageName: ${it.message}") }
            )
            onPackageChanged("removed")
        }
    }

    override fun onAppUpdated(packageName: String?) {
        packageName ?: return
        scope.launch(Dispatchers.IO) {
            context.packageManager.refreshUpdatedApplication(packageName, applicationUseCases, by = "shizuku")
            onPackageChanged("updated")
        }
    }

    companion object {
        const val CHECK_WORK = "shizuku_firewall_check"
        const val CHECK_INTERVAL_MINUTES = 15L
    }
}
