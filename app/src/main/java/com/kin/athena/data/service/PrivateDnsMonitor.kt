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

package com.kin.athena.data.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import com.kin.athena.core.logging.Logger
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOf
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Android's Private DNS with a provider hostname ("strict" mode, Android 9+): the resolver then asks that provider over
 * TLS for every app, also through the VPN, so Athena's DNS blocklists see no queries. A public LinkProperties field
 * that needs no extra permission: set on every network that Android validates, the VPN's too, and null in the
 * "Automatic" mode and when Private DNS is off.
 */
@Singleton
class PrivateDnsMonitor @Inject constructor(
    @ApplicationContext private val context: Context
) {
    /** The strict Private DNS hostname, null when there is none. Follows the networks while it is collected. */
    val strictHostname: Flow<String?> = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) flowOf(null) else callbackFlow {
        val connectivityManager = context.getSystemService(ConnectivityManager::class.java)
        if (connectivityManager == null) {
            awaitClose()
            return@callbackFlow
        }
        val hostnames = HashMap<Network, String?>()
        fun update(network: Network, hostname: String?, gone: Boolean = false) = synchronized(hostnames) {
            if (gone) hostnames.remove(network) else hostnames[network] = hostname
            trySend(hostnames.values.firstOrNull { it != null })
        }
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                update(network, linkProperties.privateDnsServerName)
            }

            override fun onLost(network: Network) {
                update(network, null, gone = true)
            }
        }
        // VPNs included: the VPN is the network apps resolve on
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            connectivityManager.registerNetworkCallback(request, callback)
        } catch (e: RuntimeException) {
            Logger.error("Private DNS: failed to follow the networks: ${e.message}")
            awaitClose()
            return@callbackFlow
        }
        awaitClose { connectivityManager.unregisterNetworkCallback(callback) }
    }.distinctUntilChanged()
}
