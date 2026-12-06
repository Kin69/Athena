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

package com.kin.athena.service.vpn.network.transport.udp

import com.kin.athena.core.logging.Logger
import com.kin.athena.service.vpn.network.transport.ip.IpHeader
import com.kin.athena.service.vpn.network.util.NetworkConstants
import com.kin.athena.service.vpn.network.util.PacketUtil
import java.nio.ByteBuffer


fun ByteBuffer.toUDPHeader(): UDPModel {
    if ((remaining()) < 8) {
        Logger.error("Minimum UDP header is 8 bytes.")
    }

    val srcPort = getShort().toInt() and 0xffff
    val destPort = getShort().toInt() and 0xffff
    val length = getShort().toInt() and 0xffff
    val checksum = getShort().toInt()
    require(length in 8..remaining() + 8) { "Malformed UDP packet: length $length" }

    return UDPModel(
        srcPort,
        destPort,
        length,
        checksum
    )
}

fun UDPModel.extractUDPData(buffer: ByteBuffer): ByteArray {
    val dataLength = this.length - 8
    val data = ByteArray(dataLength)
    buffer.get(data, 0, dataLength)

    return data
}

/** The answer to [requestPacket] from where it was sent to: a whole packet of the same IP version. */
fun createResponsePacket(ipHeader: IpHeader, requestPacket: UDPModel, responsePayload: ByteArray): ByteArray {
    val udpLength = 8 + responsePayload.size
    val headerLength = if (ipHeader.version == 6) 40 else 20
    val packet = ByteBuffer.allocate(headerLength + udpLength)

    if (ipHeader.version == 6) {
        packet.putInt(6 shl 28)
        packet.putShort(udpLength.toShort())
        packet.put(NetworkConstants.UDP_PROTOCOL)
        packet.put(TTL)
    } else {
        packet.put(0x45)
        packet.put(0)
        packet.putShort(packet.capacity().toShort())
        packet.putShort(PacketUtil.packetId.toShort())
        packet.putShort(0)
        packet.put(TTL)
        packet.put(NetworkConstants.UDP_PROTOCOL)
        packet.putShort(0)
    }
    packet.put(ipHeader.destinationIP)
    packet.put(ipHeader.sourceIP)
    if (ipHeader.version == 4) packet.putShort(10, PacketUtil.checksum(packet.array(), 0, headerLength).toShort())

    packet.putShort(requestPacket.destinationPort.toShort())
    packet.putShort(requestPacket.sourcePort.toShort())
    packet.putShort(udpLength.toShort())
    packet.putShort(0)
    packet.put(responsePayload)

    // The pseudo-header: both addresses, the protocol and the length. Mandatory for IPv6, where 0 means no checksum.
    val addresses = headerLength - ipHeader.sourceIP.size * 2
    val pseudoHeader = PacketUtil.sum(packet.array(), addresses, headerLength) + NetworkConstants.UDP_PROTOCOL + udpLength
    val checksum = PacketUtil.checksum(packet.array(), headerLength, packet.capacity(), pseudoHeader)
    packet.putShort(headerLength + 6, (if (checksum == 0) 0xFFFF else checksum).toShort())
    return packet.array()
}

private const val TTL: Byte = 64
