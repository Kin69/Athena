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

package com.kin.athena.service.utils.manager

import com.kin.athena.core.logging.Logger
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.res.stringResource
import com.kin.athena.R
import com.kin.athena.service.vpn.network.util.NetworkConstants
import com.kin.athena.presentation.components.PermissionModal
import com.kin.athena.service.vpn.service.VpnConnectionClient
import kotlinx.coroutines.launch

object VpnManager {
    /** Starts VpnConnectionClient for [source]. False if Android refused the start (it is logged). */
    fun start(context: Context, source: StartSource = StartSource.USER): Boolean {
        Logger.debug { "[Vpn] VpnManager.start source=${source.tag} by ${Logger.caller()}" }
        return startVpnService(context, source)
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    fun PermissionRequester(
        context: Context,
        isVpnRequestPermission: Boolean,
        onPermissionUpdate: (Boolean) -> Unit
    ) {
        val scope = rememberCoroutineScope()

        val sheetState = rememberModalBottomSheetState()
        val showBottomSheet = remember { mutableStateOf(false) }
        val askForPermission = remember { mutableStateOf(false) }
        val vpnPermissionIntent = VpnService.prepare(context)

        fun onEnd(granted: Boolean) {
            scope.launch { sheetState.hide() }.invokeOnCompletion {
                if (!sheetState.isVisible) {
                    onPermissionUpdate(granted)
                }
            }
        }

        if (isVpnRequestPermission) {
            PermissionModal(
                permissionName = stringResource(id = R.string.vpn_permission_title),
                permissionDescription = stringResource(id = R.string.vpn_permission_description),
                onPermissionRequest = {
                    askForPermission.value = true
                    showBottomSheet.value = false
                },
                onDismiss = { onEnd(false) },
                sheetState = sheetState
            )
        }

        val vpnPermissionLauncher = rememberLauncherForActivityResult(contract = ActivityResultContracts.StartActivityForResult()) { result ->
            Logger.debug { "[Vpn] VPN permission result=${result.resultCode} granted=${result.resultCode == Activity.RESULT_OK}" }
            onEnd(result.resultCode == Activity.RESULT_OK)
        }

        if (askForPermission.value) {
            Logger.debug { "[Vpn] Asking for the VPN permission, intent=${vpnPermissionIntent != null}" }
            vpnPermissionLauncher.launch(vpnPermissionIntent)
            askForPermission.value = false
        }
    }

    fun permissionChecker(context: Context): Boolean {
        // prepare() throws while another app holds Always-on VPN with lockdown
        return try {
            VpnService.prepare(context) == null
        } catch (e: IllegalStateException) {
            Logger.warn("VPN permission unavailable: ${e.message}")
            false
        }
    }

    private fun startVpnService(context: Context, source: StartSource): Boolean {
        val vpnServiceIntent = Intent(context, VpnConnectionClient::class.java).apply {
            action = NetworkConstants.ACTION_START_VPN
        }
        // A plain start from the app (no notification flicker); from a receiver (boot, update) or when Android refuses
        // the plain start in the background, startForegroundService, and the client calls startForeground at once.
        // Android allows that for a VPN app with consent: always on 8-11, OP_ACTIVATE_VPN or the receiver's
        // allowlist on 12+, and specialUse is allowed from BOOT_COMPLETED on 15+.
        return FirewallManager.startFirewallService(context, vpnServiceIntent, source)
    }

    fun stop(context: Context) {
        Logger.debug { "[Vpn] VpnManager.stop by ${Logger.caller()}" }
        val stopVpnServiceIntent = Intent(context, VpnConnectionClient::class.java).apply {
            action = NetworkConstants.ACTION_STOP_VPN
        }
        // A started client gets the stop command without a background check. Refused means it is not running.
        try {
            context.startService(stopVpnServiceIntent)
        } catch (e: IllegalStateException) {
            Logger.warn("Stop not delivered, the VPN client is not running: ${e.message}")
        }
    }
}
