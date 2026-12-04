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

package com.kin.athena.service.root

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import com.kin.athena.core.logging.Logger

// Which column each network interface belongs to, from Android's own view of the networks
class RootNetworks(private val context: Context, private val onChanged: () -> Unit) {
    private val names = HashMap<Network, String>()
    private val columns = HashMap<Network, Column>()
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var last: Map<String, Column> = emptyMap()

    @Synchronized
    fun snapshot(): Map<String, Column> {
        val map = LinkedHashMap<String, Column>()
        for ((network, name) in names) {
            val column = columns[network] ?: continue
            if (name == "lo" || name == "dummy0" || !RootRules.isName(name)) continue
            map[name] = column
            // 464XLAT puts IPv4 on v4-<interface>, also when it comes up later
            if (!name.startsWith("v4-") && RootRules.isName("v4-$name")) map["v4-$name"] = column
        }
        return map
    }

    fun start() {
        if (callback != null) return
        val connectivityManager = context.getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                update { columns[network] = columnOf(capabilities) }
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                update { linkProperties.interfaceName?.let { names[network] = it } ?: names.remove(network) }
            }

            override fun onLost(network: Network) {
                update {
                    names.remove(network)
                    columns.remove(network)
                }
            }
        }
        // Every network, VPNs included
        val request = NetworkRequest.Builder()
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)
            .build()
        try {
            connectivityManager.registerNetworkCallback(request, cb)
            callback = cb
        } catch (e: RuntimeException) {
            Logger.error("RootNetworks: network callback not registered: ${e.message}")
        }
    }

    fun stop() {
        val cb = callback ?: return
        callback = null
        try {
            context.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (e: RuntimeException) {
            Logger.error("RootNetworks: network callback not unregistered: ${e.message}")
        }
        synchronized(this) {
            names.clear()
            columns.clear()
            last = emptyMap()
        }
    }

    private fun update(change: () -> Unit) {
        val changed = synchronized(this) {
            change()
            val now = snapshot()
            (now != last).also { last = now }
        }
        if (changed) onChanged()
    }

    private fun columnOf(capabilities: NetworkCapabilities): Column {
        val wifi = listOf(NetworkCapabilities.TRANSPORT_WIFI, NetworkCapabilities.TRANSPORT_ETHERNET, NetworkCapabilities.TRANSPORT_BLUETOOTH,
            NetworkCapabilities.TRANSPORT_USB, NetworkCapabilities.TRANSPORT_WIFI_AWARE, NetworkCapabilities.TRANSPORT_LOWPAN)
            .any { capabilities.hasTransport(it) }
        val cellular = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) || capabilities.hasTransport(TRANSPORT_SATELLITE)
        return when {
            // Another app's VPN: the column of the networks under it
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> if (wifi == cellular) Column.BOTH else if (wifi) Column.WIFI else Column.DATA
            // IMS, MMS and other carrier networks apps can't use
            cellular && !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) -> Column.EXEMPT
            cellular -> Column.DATA
            wifi -> Column.WIFI
            else -> Column.BOTH
        }
    }

    private companion object {
        // NetworkCapabilities.TRANSPORT_SATELLITE, API 35
        const val TRANSPORT_SATELLITE = 10
    }
}
