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

package com.kin.athena

import android.os.Build
import android.app.Activity
import android.app.Application
import android.app.Service
import android.content.ComponentCallbacks2
import android.content.Context
import android.os.Process
import androidx.hilt.work.HiltWorkerFactory
import androidx.work.Configuration
import com.kin.athena.core.logging.Logger
import com.kin.athena.data.cache.AppIconCache
import com.kin.athena.data.cache.DomainCacheService
import com.kin.athena.data.service.PackageScanner
import com.kin.athena.di.firewall.RulesModule
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.presentation.screens.settings.subSettings.dns.AutoUpdateManager
import com.kin.athena.service.root.RootFirewall
import com.kin.athena.service.shizuku.PrivateDnsController
import com.kin.athena.service.shizuku.ShizukuFirewallController
import dagger.hilt.android.HiltAndroidApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltAndroidApp
class App : Application(), Configuration.Provider {

    @Inject
    lateinit var workerFactory: HiltWorkerFactory
    
    @Inject
    lateinit var domainCacheService: DomainCacheService

    @Inject
    lateinit var packageScanner: PackageScanner

    @Inject
    lateinit var shizukuController: ShizukuFirewallController

    @Inject
    lateinit var privateDnsController: PrivateDnsController

    @Inject
    lateinit var rootFirewall: RootFirewall

    @Inject
    lateinit var preferencesUseCases: PreferencesUseCases

    @Inject
    @RulesModule.ApplicationScope
    lateinit var externalScope: CoroutineScope

    @Inject
    lateinit var appIconCache: AppIconCache

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setWorkerFactory(workerFactory)
            .build()

    override fun onCreate() {
        super.onCreate()
        App.applicationContext = this
        instance = this
        Logger.debug {
            val process = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) getProcessName() else "?"
            "[App] onCreate ${BuildConfig.APPLICATION_ID} ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) ${BuildConfig.FLAVOR}/${BuildConfig.BUILD_TYPE} " +
                "SDK ${Build.VERSION.SDK_INT} process=$process"
        }
        
        // In the background: on a first start the app list fills while the splash screen is shown
        packageScanner.startIfEmpty()

        // Shizuku mode: applies the app list whenever Shizuku comes up, also when Shizuku started this process. Root
        // mode: the rules a killed process left are kept or removed, as Settings say
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P || getProcessName() == packageName) {
            shizukuController.attach()
            privateDnsController.attach()
            rootFirewall.attach()
            // Also after an app update, and for work an older version queued with another interval
            scheduleAutoUpdate()
        }
        
        // Don't initialize domains on app startup - they'll be loaded when needed
        // This significantly improves app startup time
        // Domains will be loaded when:
        // 1. VPN service starts
        // 2. User navigates to DNS settings
        // 3. User manually triggers a refresh
        // 4. Auto-update worker runs
    }
    
    // The blocklists' auto-update as Settings say: on or off, and its interval. Kept as it is when it already matches.
    private fun scheduleAutoUpdate() {
        externalScope.launch(Dispatchers.IO) {
            preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { AutoUpdateManager.ensureAutoUpdateScheduled(this@App, it.autoUpdateInterval, it.autoUpdateEnabled) },
                ifFailure = { Logger.error("Failed to load settings for the blocklist auto-update: ${it.message}") }
            )
        }
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        Logger.debug { "[App] onTrimMemory level=$level" }
        // The UI is hidden or the process is in the background: its caches go, what the VPN uses stays
        if (level >= ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN) {
            val released = appIconCache.clear()
            Logger.debug { "[App] Released ${released / 1024} KB of app icons" }
        }
    }

    companion object {
        lateinit var applicationContext: Context
        private lateinit var instance: App
    }
}

/**
 * A full backup (allowBackup without a backup agent) runs the app's process in restricted mode with the base
 * Application, where Hilt cannot inject: a service created in it would crash in Hilt_*.generatedComponent. Call first
 * in onCreate, before super.onCreate(): it kills the process, which also ends that backup, and Android starts the
 * sticky services again in a normal process.
 */
fun Service.exitIfRestrictedBackup(): Boolean {
    if (application is App) return false
    Logger.warn("${javaClass.simpleName} created in a restricted backup process, exiting pid=${Process.myPid()}")
    Process.killProcess(Process.myPid())
    return true
}

/**
 * The same for an activity launched into that process, such as the user opening Athena while a restore at install
 * runs: Hilt injects it in super.onCreate(), so call first in onCreate. finish() drops it, so the system does not
 * start it again in a process that is still restricted; the user opens Athena again in a normal one.
 */
fun Activity.exitIfRestrictedBackup(): Boolean {
    if (application is App) return false
    Logger.warn("${javaClass.simpleName} created in a restricted backup process, exiting pid=${Process.myPid()}")
    finish()
    Process.killProcess(Process.myPid())
    return true
}
