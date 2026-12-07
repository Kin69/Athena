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

package com.kin.athena.presentation.screens.home.components

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.kin.athena.R
import com.kin.athena.core.logging.Logger

/** One line under the search bar in VPN mode while strict Private DNS ([hostname]) gets around the DNS blocklists. */
@Composable
fun PrivateDnsStatusLine(hostname: String?) {
    if (hostname == null) return
    val context = LocalContext.current
    Text(
        text = stringResource(R.string.home_private_dns_strict, hostname),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier
            .fillMaxWidth()
            .clickable { openPrivateDnsSettings(context) }
            .padding(horizontal = 24.dp, vertical = 6.dp)
    )
}

// Private DNS has no settings action of its own: it is a dialog on Network & internet (Android 9+ AOSP), which the
// fragment key highlights. Some phones keep it elsewhere, then Network & internet or Settings opens.
private fun openPrivateDnsSettings(context: Context) {
    val key = "private_dns_settings"
    val network = Intent(Settings.ACTION_WIRELESS_SETTINGS)
        .putExtra(":settings:fragment_args_key", key)
        .putExtra(":settings:show_fragment_args", Bundle().apply { putString(":settings:fragment_args_key", key) })
    for (intent in listOf(network, Intent(Settings.ACTION_SETTINGS))) {
        try {
            context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return
        } catch (e: ActivityNotFoundException) {
            Logger.warn("Private DNS: no activity for ${intent.action}")
        }
    }
}
