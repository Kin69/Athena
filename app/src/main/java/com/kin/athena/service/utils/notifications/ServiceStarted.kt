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
import android.content.pm.PackageManager
import android.graphics.Color
import android.text.format.DateFormat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.NotificationUtils
import com.kin.athena.core.utils.extensions.requiresNetworkPermissions
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.presentation.MainActivity
import com.kin.athena.service.utils.receiver.FirewallActionReceiver
import com.kin.athena.service.vpn.network.util.NetworkConstants
import java.text.NumberFormat
import java.util.Date

/**
 * How many of [applications] the app list shows (with the list's system and offline app filters of [settings]) are
 * blocked on Wi-Fi, on mobile data or on both. Each app is counted once.
 */
fun blockedAppCount(applications: List<Application>, settings: Settings, packageManager: PackageManager): Int {
    return applications.count { app ->
        (!app.internetAccess || !app.cellularAccess) &&
            (settings.showSystemPackages || !app.systemApp) &&
            (settings.showOfflinePackages || app.requiresNetworkPermissions(packageManager))
    }
}

/**
 * The firewall's notification: that it protects, or until when filtering is paused, then the ads and trackers it blocked
 * today ([blockedToday], null where they are not counted) and the apps whose rules block them on a network.
 * [buttons] adds Pause filtering (Resume while paused) and Stop firewall.
 */
fun Context.serviceNotification(
    settings: Settings,
    blockedApps: Int,
    blockedToday: Long?,
    pausedUntil: Long = 0,
    buttons: Boolean = false
): Notification {
    val channelID = NotificationUtils.createNotificationChannel(
        context = this,
        channelId = "service_running",
        channelName = R.string.vpn_service_channel_name,
        channelDescription = R.string.vpn_service_channel_description,
        importance = if (settings.permanentNotification) NotificationManager.IMPORTANCE_HIGH else NotificationManager.IMPORTANCE_LOW
    )
    val paused = pausedUntil > System.currentTimeMillis()
    val title = if (paused) {
        getString(R.string.notification_paused_until, DateFormat.getTimeFormat(this).format(Date(pausedUntil)))
    } else {
        getString(R.string.notification_protecting)
    }
    val parts = buildList {
        if (blockedToday != null) {
            val count = blockedToday.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            add(resources.getQuantityString(R.plurals.notification_blocked_today, count, NumberFormat.getIntegerInstance().format(blockedToday)))
        }
        if (blockedApps > 0) {
            // While filtering is paused the app rules still apply
            val apps = if (paused) R.plurals.notification_apps_still_blocked else R.plurals.notification_apps_blocked
            add(resources.getQuantityString(apps, blockedApps, blockedApps))
        }
    }
    // One line each when expanded; collapsed, Android shows the first
    val lines = parts.ifEmpty { listOf(getString(R.string.notification_no_apps_blocked)) }

    val openApp = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )
    return NotificationCompat.Builder(this, channelID).apply {
        setContentTitle(title)
        setContentText(lines.first())
        if (lines.size > 1) setStyle(NotificationCompat.BigTextStyle().bigText(lines.joinToString("\n")))
        // Updated while it runs: only its first post may make a sound
        setOnlyAlertOnce(true)
        if (settings.permanentNotification) {
            setColorized(true)
            setOngoing(true)
            setPriority(NotificationCompat.PRIORITY_HIGH)
            setColor(Color.argb(100, 255, 100, 0))
        } else {
            setSilent(true)
            setPriority(NotificationCompat.PRIORITY_LOW)
        }
        setSmallIcon(R.drawable.logo)
        setContentIntent(openApp)
        if (buttons) {
            val context = this@serviceNotification
            // One request code per action, so each button keeps its own PendingIntent
            fun button(action: String, requestCode: Int, label: Int) = addAction(
                0,
                getString(label),
                PendingIntent.getBroadcast(
                    context,
                    requestCode,
                    Intent(context, FirewallActionReceiver::class.java).setAction(action),
                    PendingIntent.FLAG_IMMUTABLE
                )
            )
            if (paused) {
                button(NetworkConstants.ACTION_RESUME_FIREWALL, 1, R.string.notification_resume)
            } else {
                button(NetworkConstants.ACTION_PAUSE_FIREWALL, 0, R.string.notification_pause)
            }
            button(NetworkConstants.ACTION_STOP_FIREWALL, 2, R.string.notification_stop)
        }
    }.build()
}

/**
 * The service notification of the root and Shizuku firewalls, which do not count the requests they block: the apps
 * blocked. As the foreground notification of this service with a null [context], else posted over it.
 */
@SuppressLint("MissingPermission")
suspend fun Service.showStartNotification(applications: List<Application>, preferencesUseCases: PreferencesUseCases, context: Context? = null) {
    val contextNot = context ?: this

    preferencesUseCases.loadSettings.execute().fold(
        ifSuccess = { settings ->
            val blockedApps = blockedAppCount(applications, settings, contextNot.packageManager)
            Logger.debug { "[Fw] Service notification: blocked apps=$blockedApps foreground=${context == null} permanent=${settings.permanentNotification}" }
            val notification = contextNot.serviceNotification(settings, blockedApps, blockedToday = null)
            if (context == null) {
                startForeground(2, notification)
            } else {
                NotificationManagerCompat.from(contextNot).notify(2, notification)
            }
        },
        ifFailure = { Logger.error("Failed to load settings: ${it.message}") }
    )
}
/**
 * After startForegroundService, Android needs startForeground within 5 s (8), 10 s (9-14) or 30 s (15+), so this runs
 * first in onStartCommand. The service notification above (same id 2) replaces it. Another [notificationId] keeps a
 * running firewall's notification untouched.
 */
fun Service.startForegroundForStart(notificationId: Int = 2) {
    // Never raises the importance of an existing channel: the "permanent notification" choice stays
    val channelID = NotificationUtils.createNotificationChannel(
        context = this,
        channelId = "service_running",
        channelName = R.string.vpn_service_channel_name,
        channelDescription = R.string.vpn_service_channel_description,
        importance = NotificationManager.IMPORTANCE_LOW
    )
    val notification = NotificationCompat.Builder(this, channelID)
        .setContentTitle(getString(R.string.vpn_service_running))
        .setSmallIcon(R.drawable.logo)
        .setSilent(true)
        .setPriority(NotificationCompat.PRIORITY_LOW)
        .build()
    // On 29+ this uses the manifest's type, specialUse, which is allowed from BOOT_COMPLETED on 15+
    startForeground(notificationId, notification)
}
