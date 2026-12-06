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

package com.kin.athena.service.vpn.network.util

import android.os.Build
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.kin.athena.core.utils.extensions.normalizeIp
import com.kin.athena.core.utils.extensions.toIp
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * Finds IPv6 that gets around the VPN: some Unisoc phones drop the route that keeps it out of an IPv4-only VPN. Athena is
 * inside its own VPN, so the source address of an unprotected socket shows where the apps' packets go. Sends nothing.
 */
object Ipv6Leak {
    // Any global address
    private const val DESTINATION = "2000::1"

    // Unisoc's board names, and the realme C11 2021, which is named after itself and has Android 11
    private val UNISOC_BOARD = Regex("(ums\\d{3}|s9863a|sp98\\d\\d|sc98\\d\\d|rmx3231).*", RegexOption.IGNORE_CASE)

    /** A chip whose phones can leak: there IPv6 is routed into the VPN from the start. */
    val isUnisoc: Boolean by lazy {
        val manufacturer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) Build.SOC_MANUFACTURER else ""
        manufacturer.equals("Spreadtrum", ignoreCase = true) || manufacturer.equals("Unisoc", ignoreCase = true) ||
            UNISOC_BOARD.matches(Build.HARDWARE) || UNISOC_BOARD.matches(Build.BOARD)
    }

    /** Null while the VPN with [tunAddress] does not carry Athena's traffic (not yet, or not anymore). */
    fun exists(tunAddress: String): Boolean? {
        val tun = tunAddress.normalizeIp()
        if (sourceFor(NetworkConstants.VPN_DNS_ADDRESS) != tun) return null
        val source = sourceFor(DESTINATION)
        if (sourceFor(NetworkConstants.VPN_DNS_ADDRESS) != tun) return null
        return source != null && source != NetworkConstants.VPN6_ADDRESS
    }

    private fun sourceFor(destination: String): String? {
        return try {
            val socket = Os.socket(OsConstants.AF_INET6, OsConstants.SOCK_DGRAM, OsConstants.IPPROTO_UDP)
            try {
                Os.connect(socket, InetAddress.getByName(destination), 53)
                (Os.getsockname(socket) as InetSocketAddress).address.address.toIp()
            } finally {
                Os.close(socket)
            }
        } catch (e: ErrnoException) {
            // No route
            null
        } catch (e: IOException) {
            null
        }
    }
}
