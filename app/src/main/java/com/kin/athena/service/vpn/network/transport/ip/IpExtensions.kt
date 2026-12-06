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

package com.kin.athena.service.vpn.network.transport.ip

import com.kin.athena.core.utils.extensions.isIPv4Mapped
import com.kin.athena.service.vpn.network.util.NetworkConstants

/** The header of the IPv4 or IPv6 packet in the first [length] bytes. Throws when it cannot be parsed. */
fun ByteArray.toIpHeader(length: Int): IpHeader {
    require(length in 1..size) { "Malformed packet: $length of $size bytes" }
    return when (val version = byteAt(0) shr 4) {
        4 -> toIPv4Header(length)
        6 -> toIPv6Header(length)
        else -> throw IllegalArgumentException("Malformed packet: IP version $version")
    }
}

private fun ByteArray.toIPv4Header(length: Int): IpHeader {
    val headerLength = (byteAt(0) and 0x0F) * 4
    require(headerLength in 20..length) { "Malformed IPv4 packet: header of $headerLength bytes in $length" }
    return IpHeader(4, headerLength, this[9], copyOfRange(12, 16), copyOfRange(16, 20))
}

// The engine drops extension headers and puts fragments together: only an atomic fragment (RFC 6946) may still have
// its header
private fun ByteArray.toIPv6Header(length: Int): IpHeader {
    require(length >= 40 && shortAt(4) == length - 40) { "Malformed IPv6 packet: $length bytes" }
    var headerLength = 40
    var protocol = this[6]
    if (protocol == NetworkConstants.FRAGMENT_HEADER) {
        require(length >= 48 && shortAt(42) and 0xFFF9 == 0) { "IPv6 fragment" }
        headerLength = 48
        protocol = this[40]
    }
    val source = copyOfRange(8, 24)
    val destination = copyOfRange(24, 40)
    require(!source.isIPv4Mapped() && !destination.isIPv4Mapped()) { "IPv4 address in an IPv6 packet" }
    return IpHeader(6, headerLength, protocol, source, destination)
}

private fun ByteArray.byteAt(index: Int): Int = this[index].toInt() and 0xFF

private fun ByteArray.shortAt(index: Int): Int = (byteAt(index) shl 8) or byteAt(index + 1)
