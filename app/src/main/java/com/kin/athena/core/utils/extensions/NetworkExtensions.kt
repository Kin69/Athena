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

package com.kin.athena.core.utils.extensions

import android.net.NetworkCapabilities
import android.net.ConnectivityManager
import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetAddress

/**
 * Extension function to resolve an IP address to a hostname.
 *
 * @return The hostname as a String, or null if the resolution fails.
 */
suspend fun String.resolveIpToHostname(): String? {
    return withContext(Dispatchers.IO) { resolveIpToHostnameBlocking() }
}

fun String.resolveIpToHostnameBlocking(): String? {
    return try {
        val address = InetAddress.getByName(this)
        val hostName = address.hostName
        if (hostName == this || hostName == address.hostAddress) {
            null
        } else {
            hostName
        }
    } catch (e: Exception) {
        null
    }
}

/** The address as text: a dotted quad, or IPv6 in the form of RFC 5952. */
fun ByteArray.toIp(): String {
    if (size == 4) return joinToString(".") { (it.toInt() and 0xFF).toString() }
    val groups = IntArray(8) { (this[it * 2].toInt() and 0xFF shl 8) or (this[it * 2 + 1].toInt() and 0xFF) }
    // The longest run of at least two zero groups becomes ::
    var start = -1
    var length = 1
    var i = 0
    while (i < 8) {
        var end = i
        while (end < 8 && groups[end] == 0) end++
        if (end - i > length) {
            start = i
            length = end - i
        }
        i = end + 1
    }
    val text = StringBuilder(39)
    for (index in 0 until 8) {
        if (start >= 0 && index in start until start + length) {
            if (index == start) text.append("::")
        } else {
            if (text.isNotEmpty() && !text.endsWith("::")) text.append(':')
            text.append(groups[index].toString(16))
        }
    }
    return text.toString()
}

/** The bytes of a numeric address, IPv4 also for ::ffff:1.2.3.4, or null. Never resolves a name. */
fun String.toIpBytes(): ByteArray? {
    if (':' !in this) return toIPv4Bytes()
    val halves = substringBefore('%').split("::")
    if (halves.size > 2 || (halves.size == 2 && '.' in halves[0])) return null
    val head = halves[0].toIPv6Groups() ?: return null
    val tail = if (halves.size == 2) halves[1].toIPv6Groups() ?: return null else ByteArray(0)
    val zeros = 16 - head.size - tail.size
    if (if (halves.size == 2) zeros < 2 else zeros != 0) return null
    val bytes = head + ByteArray(zeros) + tail
    return if (bytes.isIPv4Mapped()) bytes.copyOfRange(12, 16) else bytes
}

fun String.normalizeIp(): String? = toIpBytes()?.toIp()

fun ByteArray.isIPv4Mapped(): Boolean {
    return size == 16 && (0 until 10).all { this[it] == 0.toByte() } && this[10] == 0xFF.toByte() && this[11] == 0xFF.toByte()
}

/** The IPv4 address inside an IPv6 address of a NAT64 prefix (RFC 6052), or null. */
fun ByteArray.nat64IPv4(prefix: ByteArray, prefixLength: Int): ByteArray? {
    if (size != 16 || prefix.size != 16 || prefixLength !in intArrayOf(32, 40, 48, 56, 64, 96)) return null
    val length = prefixLength / 8
    if ((0 until length).any { this[it] != prefix[it] }) return null
    // Byte 8 is reserved
    val positions = (length until 16).filter { it != 8 }
    return ByteArray(4) { this[positions[it]] }
}

private fun String.toIPv4Bytes(): ByteArray? {
    val parts = split(".")
    if (parts.size != 4 || parts.any { part -> part.length !in 1..3 || part.any { it !in '0'..'9' } || part.toInt() > 255 }) return null
    return ByteArray(4) { parts[it].toInt().toByte() }
}

private fun String.toIPv6Groups(): ByteArray? {
    if (isEmpty()) return ByteArray(0)
    val groups = split(":")
    var bytes = ByteArray(0)
    groups.forEachIndexed { index, group ->
        bytes += if (index == groups.lastIndex && '.' in group) {
            group.toIPv4Bytes() ?: return null
        } else {
            if (group.length !in 1..4 || group.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) return null
            val value = group.toInt(16)
            byteArrayOf((value shr 8).toByte(), value.toByte())
        }
    }
    return bytes
}

/**
 * Whether the phone is on any network that could have internet; answers at once. Athena's or another app's VPN stays
 * connected without one, so then a real network must be there too.
 */
@Suppress("DEPRECATION")
fun Context.hasNetwork(): Boolean {
    val connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    val active = connectivityManager.activeNetwork?.let(connectivityManager::getNetworkCapabilities) ?: return false
    if (!active.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return active.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    return connectivityManager.allNetworks.any { network ->
        val capabilities = connectivityManager.getNetworkCapabilities(network) ?: return@any false
        !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }
}
