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
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.kin.athena.R
import com.kin.athena.core.utils.NotificationUtils
import com.kin.athena.core.utils.extensions.doIfNotificationsAllowed
import com.kin.athena.presentation.MainActivity

@SuppressLint("MissingPermission")
fun Context.postRootNotification(text: String) {
    val channelID = NotificationUtils.createNotificationChannel(
        context = this,
        channelId = "service_running",
        channelName = R.string.vpn_service_channel_name,
        channelDescription = R.string.vpn_service_channel_description,
        importance = NotificationManager.IMPORTANCE_LOW
    )
    val pendingIntent = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )
    val notification = NotificationCompat.Builder(this, channelID)
        .setContentTitle(getString(R.string.app_name))
        .setContentText(text)
        .setStyle(NotificationCompat.BigTextStyle().bigText(text))
        .setSmallIcon(R.drawable.logo)
        .setContentIntent(pendingIntent)
        .setAutoCancel(true)
        .build()
    doIfNotificationsAllowed {
        notify("Root", 2, notification)
    }
}
