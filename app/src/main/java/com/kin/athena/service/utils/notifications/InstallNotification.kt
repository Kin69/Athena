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
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import androidx.core.app.NotificationCompat
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.NotificationUtils as CoreNotificationUtils
import com.kin.athena.core.utils.extensions.currentApplication
import com.kin.athena.core.utils.extensions.doIfNotificationsAllowed
import com.kin.athena.core.utils.extensions.getApplicationName
import com.kin.athena.domain.model.AccessType
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.model.PackageChange
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.receiver.InstallActionReceiver
import com.kin.athena.service.vpn.network.util.NetworkConstants
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

suspend fun Service.showInstallNotification(
    packageName: String,
    applicationUseCases: ApplicationUseCases,
    preferencesUseCases: PreferencesUseCases,
    firewallManager: FirewallManager
) {
    coroutineScope {
        launch {
            preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { settings ->
                    // The saved row, not a new default object: the app list may have added the row first, and the
                    // firewall and the buttons must get what is stored
                    val applicationToUse = saveInstalledApplication(packageName, settings, applicationUseCases)
                    Logger.debug {
                        "[Pkg] Install notification for $packageName (saved): uid=${applicationToUse?.uid} " +
                            "wifi=${applicationToUse?.internetAccess} cell=${applicationToUse?.cellularAccess} pinned=${applicationToUse?.isPinned} " +
                            "bypass=${applicationToUse?.bypassVpn} notify=${settings.sendNotificationOnInstall}"
                    }
                    applicationToUse?.let { app ->
                        firewallManager.updateFirewallRules(app)
                        if (settings.sendNotificationOnInstall) {
                            postInstallNotification(app)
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

/**
 * Shows, or refreshes after a button tap, the "new app installed" notification for [application], the saved row:
 * its buttons are labelled from it and each one sets the state it shows.
 */
@SuppressLint("MissingPermission")
fun Context.postInstallNotification(application: Application) {
    val channelID = CoreNotificationUtils.createNotificationChannel(
        context = this,
        channelId = "install_channel",
        channelName = R.string.notification_install_channel,
        channelDescription = R.string.notification_install_channel_desc,
        importance = NotificationManager.IMPORTANCE_MAX,
    )
    Logger.debug { "[Pkg] Showing the install notification for ${application.packageID}" }
    doIfNotificationsAllowed {
        val notification = createInstallNotification(channelID, application)
        notify("Package Install", 2, notification)
    }
}

private fun Context.createInstallNotification(
    channelID: String,
    application: Application
): Notification {
    Logger.debug {
        "[Pkg] Install notification buttons for ${application.packageID} -> ${InstallActionReceiver::class.java.simpleName}: " +
            "Wifi button=${NetworkConstants.ACTION_TOGGLE_WIFI.substringAfterLast('.')} sets allowed=${!application.internetAccess} (wifi=${application.internetAccess}), " +
            "Cellular button=${NetworkConstants.ACTION_TOGGLE_CELLURAL.substringAfterLast('.')} sets allowed=${!application.cellularAccess} (cell=${application.cellularAccess})"
    }

    return NotificationCompat.Builder(this, channelID).apply {
        setColor(Color.RED)
        setContentTitle(application.getApplicationName(packageManager))
        setContentText(getString(R.string.notification_install_message))
        setSmallIcon(android.R.drawable.stat_sys_download_done)
        setPriority(NotificationCompat.PRIORITY_HIGH)
        setColorized(true)

        addAction(createAccessAction(application, AccessType.WIFI))
        addAction(createAccessAction(application, AccessType.CELLULAR))
    }.build()
}

private fun Context.createAccessAction(application: Application, accessType: AccessType): NotificationCompat.Action {
    val allowed = when (accessType) {
        AccessType.WIFI -> application.internetAccess
        AccessType.CELLULAR -> application.cellularAccess
    }
    val intent = Intent(this, InstallActionReceiver::class.java).apply {
        action = when (accessType) {
            AccessType.WIFI -> NetworkConstants.ACTION_TOGGLE_WIFI
            AccessType.CELLULAR -> NetworkConstants.ACTION_TOGGLE_CELLURAL
        }
        // The data is part of the PendingIntent's identity (extras are not): one PendingIntent per app and network
        data = Uri.fromParts("package", application.packageID, null)
        // The state this tap sets, so a stale label cannot invert it
        putExtra(NetworkConstants.EXTRA_ALLOWED, !allowed)
    }
    val pendingIntent = PendingIntent.getBroadcast(
        this,
        // One PendingIntent per network and target state as well: the button of a notification shown before a
        // refresh keeps its own target, it is never updated to the new one
        application.uid * 4 + accessType.ordinal * 2 + if (allowed) 0 else 1,
        intent,
        PendingIntent.FLAG_IMMUTABLE
    )
    val network = when (accessType) {
        AccessType.WIFI -> "Wifi"
        AccessType.CELLULAR -> "Cellular"
    }
    return NotificationCompat.Action.Builder(
        android.R.drawable.ic_menu_close_clear_cancel,
        "${getEnableDisableText(allowed)} $network",
        pendingIntent
    ).build()
}

private fun Context.getEnableDisableText(isEnabled: Boolean): String {
    return if (isEnabled) this.getString(R.string.common_disable) else this.getString(R.string.common_enable)
}