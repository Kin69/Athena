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
 * One line under the search bar in Shizuku mode, only when something is wrong: why the kernel does not enforce the
 * rules. [onRetry] and [onRequestPermission] are the line's tap action where one helps.
 */
@Composable
fun ShizukuStatusLine(state: ShizukuState, onRetry: () -> Unit, onRequestPermission: () -> Unit) {
    var action: (() -> Unit)? = null
    val text = when (state) {
        ShizukuState.Off, ShizukuState.Applying, is ShizukuState.Enforced, ShizukuState.Releasing -> return
        is ShizukuState.Unsupported -> {
            when (state.reason) {
                ShizukuState.Unsupported.Reason.ANDROID_VERSION -> stringResource(R.string.home_shizuku_needs_android13)
                ShizukuState.Unsupported.Reason.SHIZUKU_VERSION -> stringResource(R.string.home_shizuku_update_shizuku)
            }
        }
        ShizukuState.WaitingForShizuku -> {
            stringResource(R.string.home_shizuku_waiting)
        }
        ShizukuState.NeedsPermission -> {
            action = onRequestPermission
            stringResource(R.string.home_shizuku_permission)
        }
        is ShizukuState.Partial -> {
            action = onRetry
            if (state.summary.wifiWatcher == ShizukuFirewallController.WIFI_WATCHER_FAILED) {
                stringResource(R.string.home_shizuku_watcher_failed)
            } else {
                pluralStringResource(R.plurals.home_shizuku_partial, state.summary.failed, state.summary.failed)
            }
        }
        ShizukuState.Frozen -> {
            stringResource(R.string.home_shizuku_frozen)
        }
        is ShizukuState.Failed -> {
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
        is ShizukuState.ReleasePending -> {
            if (state.needsPermission) {
                action = onRequestPermission
                stringResource(R.string.home_shizuku_release_permission)
            } else {
                stringResource(R.string.home_shizuku_release_waiting)
            }
        }
        is ShizukuState.StopFailed -> {
            action = onRetry
            stringResource(R.string.home_shizuku_stop_failed)
        }
    }
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier
            .fillMaxWidth()
            .then(action?.let { Modifier.clickable(onClick = it) } ?: Modifier)
            .padding(horizontal = 24.dp, vertical = 6.dp)
    )
}
