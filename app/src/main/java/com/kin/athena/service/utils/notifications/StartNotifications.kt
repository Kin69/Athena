/*
 * Copyright (C) 2026 Vexzure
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

import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.NotificationUtils
import com.kin.athena.presentation.MainActivity
import com.kin.athena.service.utils.manager.StartSource
import com.kin.athena.service.vpn.network.util.NetworkConstants
import com.kin.athena.service.vpn.service.VpnConnectionClient

// The firewall service notification (ServiceStarted.kt) uses id 2 on this channel
private const val SERVICE_NOTIFICATION_ID = 2
private const val SERVICE_CHANNEL_ID = "service_running"
private const val NOT_RUNNING_CHANNEL_ID = "firewall_not_running"
private const val NOT_RUNNING_NOTIFICATION_ID = 7

/**
 * After startForegroundService, Android needs startForeground within 5 s (8), 10 s (9-14) or 30 s (15+), or it kills
 * the app. Called first thing in onStartCommand, before anything slow. The service's own notification replaces it.
 * [notificationId] other than 2 keeps a running firewall's notification untouched.
 */
fun Service.startForegroundForStart(notificationId: Int = SERVICE_NOTIFICATION_ID) {
    // Never raises the importance of an existing channel: the user's "permanent notification" choice stays
    val channelId = NotificationUtils.createNotificationChannel(
        context = this,
        channelId = SERVICE_CHANNEL_ID,
        channelName = R.string.vpn_service_channel_name,
        channelDescription = R.string.vpn_service_channel_description,
        importance = NotificationManager.IMPORTANCE_LOW
    )
    val notification = NotificationCompat.Builder(this, channelId)
        .setContentTitle(getString(R.string.vpn_service_running))
        .setSmallIcon(R.drawable.logo)
        .setSilent(true)
        .setPriority(NotificationCompat.PRIORITY_LOW)
        .build()
    // Two arguments: on 29+ this uses the manifest's type, specialUse (allowed from BOOT_COMPLETED on 15+)
    startForeground(notificationId, notification)
}

/**
 * Tells the user that the firewall should be running but could not start (boot, Always-on, update, restart after a
 * crash), instead of leaving it off silently. With VPN consent a tap starts the VPN directly (a notification tap may
 * start a foreground service on every version); otherwise it opens the app.
 */
fun showFirewallNotRunningNotification(context: Context, source: StartSource, reason: String, canStartVpn: Boolean) {
    Logger.warn("Firewall is not running (source=${source.tag}): $reason")
    try {
        val notifications = NotificationManagerCompat.from(context)
        if (!notifications.areNotificationsEnabled()) {
            Logger.debug { "[Fw] Not-running notification not shown: notifications are off" }
            return
        }
        val channelId = NotificationUtils.createNotificationChannel(
            context = context,
            channelId = NOT_RUNNING_CHANNEL_ID,
            channelName = R.string.firewall_not_running_channel_name,
            channelDescription = R.string.firewall_not_running_channel_description,
            importance = NotificationManager.IMPORTANCE_DEFAULT
        )
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val tap = if (canStartVpn) {
            val start = Intent(context, VpnConnectionClient::class.java).apply {
                action = NetworkConstants.ACTION_START_VPN
                putExtra(NetworkConstants.EXTRA_START_SOURCE, StartSource.USER.tag)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                start.putExtra(NetworkConstants.EXTRA_START_FOREGROUND, true)
                PendingIntent.getForegroundService(context, NOT_RUNNING_NOTIFICATION_ID, start, flags)
            } else {
                PendingIntent.getService(context, NOT_RUNNING_NOTIFICATION_ID, start, flags)
            }
        } else {
            PendingIntent.getActivity(context, NOT_RUNNING_NOTIFICATION_ID, Intent(context, MainActivity::class.java), flags)
        }
        val notification = NotificationCompat.Builder(context, channelId)
            .setContentTitle(context.getString(R.string.firewall_not_running_title))
            .setContentText(context.getString(if (canStartVpn) R.string.firewall_not_running_tap_start else R.string.firewall_not_running_tap_open))
            .setSmallIcon(R.drawable.logo)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(NotificationCompat.CATEGORY_ERROR)
            .setContentIntent(tap)
            .setAutoCancel(true)
            .build()
        notifications.notify(NOT_RUNNING_NOTIFICATION_ID, notification)
        Logger.debug { "[Fw] Not-running notification shown: source=${source.tag} reason=$reason tapStarts=$canStartVpn" }
    } catch (e: SecurityException) {
        Logger.warn("Could not show the not-running notification: ${e.message}")
    } catch (e: RuntimeException) {
        Logger.error("Could not show the not-running notification: ${e.message}", e)
    }
}

/** The firewall is running again: the not-running notification is stale. */
fun cancelFirewallNotRunningNotification(context: Context) {
    try {
        NotificationManagerCompat.from(context).cancel(NOT_RUNNING_NOTIFICATION_ID)
    } catch (e: RuntimeException) {
        Logger.debug(e) { "[Fw] Cancelling the not-running notification failed" }
    }
}
