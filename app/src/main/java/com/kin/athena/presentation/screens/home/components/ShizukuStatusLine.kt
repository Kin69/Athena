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

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.kin.athena.R
import com.kin.athena.service.shizuku.ShizukuFirewallController
import com.kin.athena.service.shizuku.ShizukuState

/**
 * One line under the search bar in Shizuku mode: what the kernel enforces, or why it does not. [onRetry] and
 * [onRequestPermission] are the line's tap action where one helps.
 */
@Composable
fun ShizukuStatusLine(state: ShizukuState, onRetry: () -> Unit, onRequestPermission: () -> Unit) {
    var error = false
    var action: (() -> Unit)? = null
    val text = when (state) {
        ShizukuState.Off -> return
        is ShizukuState.Unsupported -> {
            error = true
            when (state.reason) {
                ShizukuState.Unsupported.Reason.ANDROID_VERSION -> stringResource(R.string.home_shizuku_needs_android13)
                ShizukuState.Unsupported.Reason.SHIZUKU_VERSION -> stringResource(R.string.home_shizuku_update_shizuku)
            }
        }
        ShizukuState.WaitingForShizuku -> {
            error = true
            stringResource(R.string.home_shizuku_waiting)
        }
        ShizukuState.NeedsPermission -> {
            error = true
            action = onRequestPermission
            stringResource(R.string.home_shizuku_permission)
        }
        ShizukuState.Applying -> stringResource(R.string.home_shizuku_applying)
        is ShizukuState.Enforced -> enforcedText(state.summary)
        is ShizukuState.Partial -> {
            error = true
            action = onRetry
            if (state.summary.wifiWatcher == ShizukuFirewallController.WIFI_WATCHER_FAILED) {
                stringResource(R.string.home_shizuku_watcher_failed)
            } else {
                pluralStringResource(R.plurals.home_shizuku_partial, state.summary.failed, state.summary.failed)
            }
        }
        ShizukuState.Frozen -> {
            error = true
            stringResource(R.string.home_shizuku_frozen)
        }
        is ShizukuState.Failed -> {
            error = true
            if (state.reason != ShizukuState.FailReason.API_MISSING) action = onRetry
            when (state.reason) {
                ShizukuState.FailReason.SERVICE_TIMEOUT -> stringResource(R.string.home_shizuku_failed_timeout)
                ShizukuState.FailReason.SERVICE_STOPPED -> stringResource(R.string.home_shizuku_failed_stopped)
                ShizukuState.FailReason.NOT_RESPONDING -> stringResource(R.string.home_shizuku_not_responding)
                ShizukuState.FailReason.NO_PERMISSION -> stringResource(R.string.home_shizuku_failed_permission)
                ShizukuState.FailReason.API_MISSING -> stringResource(R.string.home_shizuku_failed_api)
                ShizukuState.FailReason.CHAIN_OFF -> stringResource(R.string.home_shizuku_failed_chain)
                ShizukuState.FailReason.ERROR -> stringResource(R.string.home_shizuku_failed)
            }
        }
        ShizukuState.Releasing -> stringResource(R.string.home_shizuku_releasing)
        is ShizukuState.ReleasePending -> {
            error = true
            if (state.needsPermission) {
                action = onRequestPermission
                stringResource(R.string.home_shizuku_release_permission)
            } else {
                stringResource(R.string.home_shizuku_release_waiting)
            }
        }
        is ShizukuState.StopFailed -> {
            error = true
            action = onRetry
            stringResource(R.string.home_shizuku_stop_failed)
        }
    }
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        color = if (error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier
            .fillMaxWidth()
            .then(action?.let { Modifier.clickable(onClick = it) } ?: Modifier)
            .padding(horizontal = 24.dp, vertical = 6.dp)
    )
}

@Composable
private fun enforcedText(summary: ShizukuState.Summary): String {
    val blocked = summary.enforced + summary.unverified
    val lines = mutableListOf<String>()
    lines += when {
        summary.blockedMobile > 0 || summary.blockedWifi > 0 -> {
            val split = stringResource(R.string.home_shizuku_blocked_split, summary.blockedAll, summary.blockedMobile, summary.blockedWifi)
            if (summary.unverified > 0) split + " " + stringResource(R.string.home_shizuku_unconfirmed) else split
        }
        summary.unverified > 0 -> pluralStringResource(R.plurals.home_shizuku_blocked_unverified, blocked, blocked)
        else -> pluralStringResource(R.plurals.home_shizuku_blocked, blocked, blocked)
    }
    // The Wi-Fi-only blocks follow the network through the watcher in the user service
    when (summary.wifiWatcher) {
        ShizukuFirewallController.WIFI_WATCHER_BLOCKING -> lines += stringResource(R.string.home_shizuku_watcher_blocking)
        ShizukuFirewallController.WIFI_WATCHER_ALLOWING -> lines += stringResource(R.string.home_shizuku_watcher_allowing)
    }
    if (summary.notBlockable > 0) {
        lines += pluralStringResource(R.plurals.home_shizuku_not_blockable, summary.notBlockable, summary.notBlockable)
    }
    return lines.joinToString("\n")
}
