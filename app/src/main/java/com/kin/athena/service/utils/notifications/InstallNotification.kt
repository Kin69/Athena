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

package com.kin.athena.service.utils.notifications

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.graphics.Color
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.core.app.NotificationCompat
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.NotificationUtils as CoreNotificationUtils
import com.kin.athena.core.utils.extensions.currentApplication
import com.kin.athena.core.utils.extensions.doIfNotificationsAllowed
import com.kin.athena.core.utils.extensions.getApplicationName
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.model.PackageChange
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.root.service.RootConnectionService
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.vpn.network.util.NetworkConstants
import com.kin.athena.service.vpn.service.VpnConnectionClient
import com.kin.athena.service.vpn.service.VpnConnectionServer
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

@SuppressLint("MissingPermission")
suspend fun Service.showInstallNotification(
    packageName: String,
    applicationUseCases: ApplicationUseCases,
    preferencesUseCases: PreferencesUseCases,
    useRootMode: Boolean = false,
    firewallManager: FirewallManager,
    application: Application? = null
) {
    val channelID = CoreNotificationUtils.createNotificationChannel(
        context = this,
        channelId = "install_channel",
        channelName = R.string.notification_install_channel,
        channelDescription = R.string.notification_install_channel_desc,
        importance = NotificationManager.IMPORTANCE_MAX,
    )

    coroutineScope {
        launch {
            preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { settings ->
                    // The saved row, not a new default object: the app list may have added the row first, and the
                    // firewall and the buttons must get what is stored
                    val applicationToUse = application ?: saveInstalledApplication(packageName, settings, applicationUseCases)
                    Logger.debug {
                        "[Pkg] Install notification for $packageName (${if (application != null) "given" else "saved"}): uid=${applicationToUse?.uid} " +
                            "wifi=${applicationToUse?.internetAccess} cell=${applicationToUse?.cellularAccess} pinned=${applicationToUse?.isPinned} " +
                            "bypass=${applicationToUse?.bypassVpn} root=$useRootMode notify=${settings.sendNotificationOnInstall}"
                    }
                    applicationToUse?.let { app ->
                        firewallManager.updateFirewallRules(app)
                        if (settings.sendNotificationOnInstall) {
                            showNotification(packageName, channelID, app, useRootMode)
                        }
                    } ?: run {
                        Logger.error("Failed to save application for package $packageName")
                    }
                },
                ifFailure = { Logger.error("Failed to load settings: ${it.message}") }
            )
        }
    }
}

private suspend fun Service.saveInstalledApplication(
    packageName: String,
    settings: Settings,
    applicationUseCases: ApplicationUseCases
): Application? {
    val current = packageManager.currentApplication(packageName, settings.wiFiDefault, settings.cellularDefault) ?: return null
    return applicationUseCases.handlePackageChange.execute(PackageChange.Installed(current)).fold(
        ifSuccess = { it },
        ifFailure = {
            Logger.error("Failed to save application $packageName: ${it.message}")
            null
        }
    )
}

@SuppressLint("MissingPermission")
private fun Service.showNotification(
    packageName: String,
    channelID: String,
    application: Application,
    useRootMode: Boolean
) {
    Logger.debug { "[Pkg] Showing the install notification for $packageName" }
    doIfNotificationsAllowed {
        val notification = createInstallNotification(packageName, channelID, application, useRootMode)
        notify("Package Install", 2, notification)
    }
}

private fun Service.createInstallNotification(
    packageName: String,
    channelID: String,
    application: Application,
    useRootMode: Boolean
): Notification {
    val serviceClass = if (useRootMode) RootConnectionService::class.java else VpnConnectionServer::class.java
    Logger.debug {
        "[Pkg] Install notification buttons for $packageName -> ${serviceClass.simpleName}: " +
            "Wifi button=${NetworkConstants.ACTION_TOGGLE_WIFI.substringAfterLast('.')} (wifi=${application.internetAccess}), " +
            "Cellular button=${NetworkConstants.ACTION_TOGGLE_CELLURAL.substringAfterLast('.')} (cell=${application.cellularAccess})"
    }

    return NotificationCompat.Builder(this, channelID).apply {
        setColor(Color.RED)
        setContentTitle(application.getApplicationName(packageManager))
        setContentText(getString(R.string.notification_install_message))
        setSmallIcon(android.R.drawable.stat_sys_download_done)
        setPriority(NotificationCompat.PRIORITY_HIGH)
        setColorized(true)

        addAction(createToggleWifiAction(packageName, serviceClass, application))
        addAction(createToggleCellularAction(packageName, serviceClass, application))
    }.build()
}

private fun Service.createToggleWifiAction(
    packageName: String,
    serviceClass: Class<*>,
    application: Application
): NotificationCompat.Action {
    val toggleWifiIntent = createPendingIntent(
        packageName,
        serviceClass,
        NetworkConstants.ACTION_TOGGLE_WIFI
    )
    return NotificationCompat.Action.Builder(
        android.R.drawable.ic_menu_close_clear_cancel,
        "${getEnableDisableText(application.internetAccess)} Wifi",
        toggleWifiIntent
    ).build()
}

private fun Service.createToggleCellularAction(
    packageName: String,
    serviceClass: Class<*>,
    application: Application
): NotificationCompat.Action {
    val toggleCellularIntent = createPendingIntent(
        packageName,
        serviceClass,
        NetworkConstants.ACTION_TOGGLE_CELLURAL
    )
    return NotificationCompat.Action.Builder(
        android.R.drawable.ic_menu_close_clear_cancel,
        "${getEnableDisableText(application.cellularAccess)} Cellular",
        toggleCellularIntent
    ).build()
}

private fun Service.createPendingIntent(
    packageName: String,
    serviceClass: Class<*>,
    action: String
): PendingIntent {
    return PendingIntent.getService(
        this,
        packageName.hashCode() + action.hashCode(),
        Intent(this, serviceClass).apply {
            this.action = action
            putExtra("packageName", packageName)
        },
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )
}

private fun Service.getEnableDisableText(isEnabled: Boolean): String {
    return if (isEnabled) this.getString(R.string.common_disable) else this.getString(R.string.common_enable)
}