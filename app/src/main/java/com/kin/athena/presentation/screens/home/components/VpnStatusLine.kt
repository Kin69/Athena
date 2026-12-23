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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.kin.athena.R
import com.kin.athena.service.utils.manager.VpnBlock

/** What keeps VPN mode from starting, as the setup sheet says it. */
@Composable
fun VpnBlock.text(): String = when (this) {
    VpnBlock.Refused -> stringResource(R.string.vpn_block_refused)
    is VpnBlock.AlwaysOn -> appName?.let { stringResource(R.string.vpn_block_always_on, it) } ?: stringResource(R.string.vpn_block_always_on_unknown)
    VpnBlock.Restricted -> stringResource(R.string.vpn_block_restricted)
    VpnBlock.NoDialog -> stringResource(R.string.vpn_block_no_dialog)
}

/**
 * One line under the search bar in VPN mode while the user's last start had no VPN permission. A tap does what the
 * shield does ([onRetry]): the setup sheet, with Android's VPN settings for another Always-on app.
 */
@Composable
fun VpnStatusLine(block: VpnBlock?, onRetry: () -> Unit) {
    if (block == null) return
    Text(
        text = if (block == VpnBlock.Refused) stringResource(R.string.vpn_block_refused_tap) else block.text(),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onRetry)
            .padding(horizontal = 24.dp, vertical = 6.dp)
    )
}
