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

package com.kin.athena.service.firewall.utils

import android.content.Context
import android.net.ConnectivityManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Process.INVALID_UID
import android.os.SystemClock
import androidx.core.content.ContextCompat
import com.kin.athena.service.vpn.network.util.NetworkConstants
import com.kin.athena.core.logging.Logger
import com.kin.athena.service.firewall.model.FireWallModel
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.UnknownHostException
import java.nio.ByteOrder
import javax.inject.Inject

/** The private, link-local and loopback addresses, IPv6's unique local ones among them. */
fun isLocalIp(address: ByteArray): Boolean {
    val first = address[0].toInt() and 0xFF
    val second = address[1].toInt() and 0xFF
    if (address.size == 16) {
        return when {
            first and 0xFE == 0xFC -> true
            first == 0xFE && second and 0xC0 == 0x80 -> true
            else -> address.last() == 1.toByte() && address.count { it != 0.toByte() } == 1
        }
    }
    return when {
        first == 10 -> true
        first == 172 && second in 16..31 -> true
        first == 192 && second == 168 -> true
        first == 169 && second == 254 -> true
        first == 127 -> true
        else -> false
    }
}


class ConnectivityUtils @Inject constructor(
    private val context: Context
) {
    private val connectivityManager = ContextCompat.getSystemService(context, ConnectivityManager::class.java)
    // Debug builds only. Called for every checked packet, so each kind of failure is logged once a minute.
    private val failureLog = Logger.Throttle()

    // ConnectivityManager.getConnectionOwnerUid (API 29+), looked up once; null below API 29
    private val ownerUidMethod by lazy {
        try {
            ConnectivityManager::class.java.getMethod(
                "getConnectionOwnerUid",
                Int::class.javaPrimitiveType,
                InetSocketAddress::class.java,
                InetSocketAddress::class.java
            )
        } catch (e: NoSuchMethodException) {
            null
        }
    }

    // API 24-28: the sockets of /proc/net/{tcp,tcp6} or {udp,udp6} by "local>remote" (IPv4, also v4-mapped IPv6),
    // read again on a miss. Called on the tunnel thread only.
    private val procTables = HashMap<String, Map<String, Int>>()
    private val procReadAt = HashMap<String, Long>()

    // API 29+: the owner found for a flow (protocol and both endpoints) and when, see getConnectionOwnerUid
    private val flowOwners = object : LinkedHashMap<String, Pair<Int, Long>>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Pair<Int, Long>>?) = size > FLOW_OWNERS_MAX
    }

    /**
     * The uid that owns the connection of [packet], or INVALID_UID. Called on the tunnel thread for a TCP SYN and for
     * every UDP datagram.
     *
     * On API 29+ each lookup is a binder call into system_server, and Android 10's system_server also opens a netlink
     * socket per call that it never closes (InetDiagMessage), so it crashes after ~32 k lookups. A found owner is
     * therefore kept per flow for [FLOW_OWNER_MS]; an unknown one is asked again at the next packet, as the socket may
     * not be in the kernel's table yet.
     */
    fun getConnectionOwnerUid(packet: FireWallModel): Int {
        // Only TCP and UDP connections have an owner to look up
        if (packet.protocol != NetworkConstants.TCP_PROTOCOL && packet.protocol != NetworkConstants.UDP_PROTOCOL) return INVALID_UID
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return lookupConnectionOwnerUid(packet)

        val key = "${packet.protocol}|${packet.sourceIP}:${packet.sourcePort}>${packet.destinationIP}:${packet.destinationPort}"
        val now = SystemClock.elapsedRealtime()
        synchronized(flowOwners) {
            flowOwners[key]?.let { (uid, foundAt) -> if (now - foundAt < FLOW_OWNER_MS) return uid }
        }
        val uid = lookupConnectionOwnerUid(packet)
        if (uid != INVALID_UID) synchronized(flowOwners) { flowOwners[key] = uid to now }
        return uid
    }

    private fun lookupConnectionOwnerUid(packet: FireWallModel): Int {
        if (connectivityManager == null) {
            Logger.error("ConnectivityManager is not available")
            return INVALID_UID
        }

        return try {
            val localInetSocketAddress = InetSocketAddress(packet.sourceIP, packet.sourcePort)
            val remoteInetSocketAddress = InetSocketAddress(packet.destinationIP, packet.destinationPort)

            val method = ownerUidMethod ?: throw NoSuchMethodException("getConnectionOwnerUid")

            val uid = method.invoke(connectivityManager, packet.protocol, localInetSocketAddress, remoteInetSocketAddress) as? Int ?: INVALID_UID
            uid
        } catch (e: NoSuchMethodException) {
            if (failureLog.shouldLog("no-method")) Logger.debug { "[Rules] No getConnectionOwnerUid, reading /proc/net instead" }
            try {
                val uid = getUidForConnectionOldMethod(packet)
                return uid
            } catch (e: Exception) {
                if (failureLog.shouldLog(e.javaClass)) Logger.debug(e) { "[Rules] Cannot read the connection owner from /proc/net" }
                INVALID_UID
            }
        } catch (e: IllegalAccessException) {
            Logger.error("Illegal access to method: ${e.message}")
            INVALID_UID
        } catch (e: InvocationTargetException) {
            if (failureLog.shouldLog(e.targetException?.javaClass ?: e.javaClass)) {
                Logger.debug(e.targetException) { "[Rules] getConnectionOwnerUid failed for ${packet.destinationIP}:${packet.destinationPort}" }
            }
            INVALID_UID
        } catch (e: Exception) {
            Logger.error("Unexpected error: ${e.message}")
            INVALID_UID
        }
    }

    /**
     * The owner of a connection from /proc/net (API 24-28, no getConnectionOwnerUid). The table is kept and read
     * again only when the connection is not in it, or after [PROC_TABLE_MAX_AGE_MS]: one read serves a burst of new
     * connections, whose sockets all exist before their first packet. Java sockets are dual-stack, so their IPv4
     * connections are in tcp6/udp6 as v4-mapped addresses.
     */
    private fun getUidForConnectionOldMethod(fireWallModel: FireWallModel): Int {
        val table = when (fireWallModel.protocol) {
            NetworkConstants.TCP_PROTOCOL -> "tcp"
            NetworkConstants.UDP_PROTOCOL -> "udp"
            else -> return -1
        }
        val key = "${fireWallModel.sourceIP}:${fireWallModel.sourcePort}>${fireWallModel.destinationIP}:${fireWallModel.destinationPort}"
        val now = SystemClock.uptimeMillis()
        val readAt = procReadAt[table] ?: 0L
        if (now - readAt < PROC_TABLE_MAX_AGE_MS) procTables[table]?.get(key)?.let { return it }
        // A miss right after a read is not read again at once (a connection that is gone, or not IPv4)
        if (now - readAt < PROC_TABLE_MIN_REREAD_MS) return -1
        val sockets = HashMap<String, Int>()
        for (file in arrayOf("/proc/net/$table", "/proc/net/${table}6")) {
            try {
                File(file).forEachLine { line -> parseProcLine(line)?.let { (k, uid) -> sockets[k] = uid } }
            } catch (e: java.io.IOException) {
                if (failureLog.shouldLog(file)) Logger.debug(e) { "[Rules] Cannot read $file" }
            }
        }
        procTables[table] = sockets
        procReadAt[table] = now
        return sockets[key] ?: -1
    }

    // "  0: 0100000A:1F90 0200000A:0050 01 ... uid ..." -> "10.0.0.1:8080>10.0.0.2:80" to uid; null for a header,
    // IPv6 that is not v4-mapped or a malformed line
    private fun parseProcLine(line: String): Pair<String, Int>? {
        val columns = line.trim().split(' ').filter { it.isNotEmpty() }
        if (columns.size < 8 || !columns[0].endsWith(":")) return null
        val local = procAddress(columns[1]) ?: return null
        val remote = procAddress(columns[2]) ?: return null
        val uid = columns[7].toIntOrNull() ?: return null
        return "$local>$remote" to uid
    }

    private fun procAddress(column: String): String? {
        val (address, port) = column.split(":").takeIf { it.size == 2 } ?: return null
        val v4 = when (address.length) {
            8 -> address
            32 -> if (address.startsWith(V4_MAPPED_PREFIX)) address.substring(24) else return null
            else -> return null
        }
        return try {
            "${parseHexToIp(v4)}:${parseHexToPort(port)}"
        } catch (e: NumberFormatException) {
            null
        }
    }

    private fun parseHexToIp(hexIp: String): String {
        val ipBytes = hexIp.chunked(2).map { it.toInt(16) }
        return ipBytes.reversed().joinToString(".")
    }

    private fun parseHexToPort(hexPort: String): Int {
        return hexPort.toInt(16)
    }

    private companion object {
        const val PROC_TABLE_MAX_AGE_MS = 1000L
        const val PROC_TABLE_MIN_REREAD_MS = 5L
        // ::ffff:0:0/96 as /proc/net/tcp6 prints it (four little-endian 32-bit words)
        const val V4_MAPPED_PREFIX = "0000000000000000FFFF0000"
        const val FLOW_OWNERS_MAX = 4096
        // A port freed by one app can be taken by another, so an owner is asked again after this
        const val FLOW_OWNER_MS = 30_000L
    }
}