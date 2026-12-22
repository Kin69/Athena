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

package com.kin.athena.service.vpn.network.transport.tcp

import com.kin.athena.core.logging.Logger
import java.nio.ByteBuffer
import java.nio.ByteOrder

object TcpConstants {
    const val MIN_HEADER_LENGTH_BYTES = 20
    const val OFFSET_SOURCE_PORT = 0
    const val OFFSET_DESTINATION_PORT = 2
    const val OFFSET_DATA_OFFSET_RESERVED_NS = 12
    const val OFFSET_FLAGS = 13
    const val OFFSET_OPTIONS = 20

    const val DATA_OFFSET_MASK = 0xF0
    const val DATA_OFFSET_SHIFT = 4

    const val OPT_KIND_EOL = 0
    const val OPT_KIND_NOP = 1
    const val OPT_KIND_MSS = 2
    const val OPT_KIND_WINDOW_SCALE = 3
    const val OPT_KIND_SACK_PERMITTED = 4
    const val OPT_KIND_TIMESTAMP = 8

    const val OPT_LEN_MSS = 4
    const val OPT_LEN_WINDOW_SCALE = 3
    const val OPT_LEN_SACK_PERMITTED = 2
    const val OPT_LEN_TIMESTAMP = 10
}

enum class TCPFlag(val bitPosition: Int) {
    FIN(0),
    SYN(1),
    RST(2),
    PSH(3),
    ACK(4),
    URG(5),
    ECE(6),
    CWR(7);

    val flagValue: Int = 1 shl bitPosition
}

/** The ports and flags of a TCP header, the only parts the rules read. */
data class TCPHeader(
    val sourcePort: Int,
    val destinationPort: Int,
    val flags: Set<TCPFlag> = emptySet(),
) {
    companion object {
        // Rate limiting for malformed packet logging
        private var lastMalformedLogTime = 0L
        private var malformedPacketCount = 0L
        private const val LOG_INTERVAL_MS = 5000L // Log every 5 seconds
        
        private fun logMalformedPacket(reason: String, buffer: ByteBuffer? = null) {
            malformedPacketCount++
            val currentTime = System.currentTimeMillis()
            if (currentTime - lastMalformedLogTime > LOG_INTERVAL_MS) {
                val packetHex = buffer?.let { buf ->
                    val originalPos = buf.position()
                    buf.position(0)
                    val bytes = ByteArray(minOf(buf.remaining(), 60)) // Log first 60 bytes
                    buf.get(bytes)
                    buf.position(originalPos)
                    bytes.joinToString(" ") { "%02x".format(it) }
                } ?: "N/A"
                Logger.warn("TCP malformed packets detected ($malformedPacketCount total): $reason | Packet hex: $packetHex")
                lastMalformedLogTime = currentTime
                malformedPacketCount = 0
            }
        }
        
        /**
         * Reads the header at the buffer's position and moves the position past it. A header that is too short, has a
         * bad Data Offset or a malformed option throws IllegalArgumentException, so its packet is dropped.
         */
        @Synchronized
        fun fromByteBuffer(buffer: ByteBuffer): TCPHeader {
            val originalPosition = buffer.position()
            if (buffer.remaining() < TcpConstants.MIN_HEADER_LENGTH_BYTES) {
                throw IllegalArgumentException("Buffer too small for TCP header. Min ${TcpConstants.MIN_HEADER_LENGTH_BYTES} bytes required, got ${buffer.remaining()}.")
            }
            buffer.order(ByteOrder.BIG_ENDIAN)

            val sourcePort = buffer.getShort(originalPosition + TcpConstants.OFFSET_SOURCE_PORT).toInt() and 0xFFFF
            val destinationPort = buffer.getShort(originalPosition + TcpConstants.OFFSET_DESTINATION_PORT).toInt() and 0xFFFF

            val byte12 = buffer.get(originalPosition + TcpConstants.OFFSET_DATA_OFFSET_RESERVED_NS).toInt() and 0xFF
            val parsedDataOffset = (byte12 and TcpConstants.DATA_OFFSET_MASK) ushr TcpConstants.DATA_OFFSET_SHIFT

            val flagsByte = buffer.get(originalPosition + TcpConstants.OFFSET_FLAGS).toInt() and 0xFF
            val parsedFlags = mutableSetOf<TCPFlag>()
            TCPFlag.entries.forEach { flag ->
                if ((flagsByte and flag.flagValue) != 0) {
                    parsedFlags.add(flag)
                }
            }

            // Reject malformed packets with invalid Data Offset
            if (parsedDataOffset == 0) {
                // Rate-limited logging for malformed packets with raw data
                val bufferCopy = buffer.duplicate()
                bufferCopy.position(originalPosition)
                logMalformedPacket("Data Offset is 0", bufferCopy)
                throw IllegalArgumentException("Malformed TCP packet: Data Offset cannot be 0")
            }
            
            val actualHeaderLengthBytes = parsedDataOffset * 4
            if (actualHeaderLengthBytes < TcpConstants.MIN_HEADER_LENGTH_BYTES) {
                val bufferCopy = buffer.duplicate()
                bufferCopy.position(originalPosition)
                logMalformedPacket("Data Offset $parsedDataOffset: calculated header length $actualHeaderLengthBytes bytes is less than minimum ${TcpConstants.MIN_HEADER_LENGTH_BYTES} bytes", bufferCopy)
                throw IllegalArgumentException("Malformed TCP packet: Data Offset $parsedDataOffset produces invalid header length")
            }
            if (buffer.remaining() < actualHeaderLengthBytes) {
                throw IllegalArgumentException("Buffer remaining bytes (${buffer.remaining()}) insufficient for declared header length ($actualHeaderLengthBytes bytes) from current position.")
            }

            checkOptions(buffer, originalPosition + TcpConstants.OFFSET_OPTIONS, originalPosition + actualHeaderLengthBytes)

            buffer.position(originalPosition + actualHeaderLengthBytes)

            return TCPHeader(
                sourcePort = sourcePort,
                destinationPort = destinationPort,
                flags = parsedFlags,
            )
        }

        /**
         * Checks the options in [from, to) without keeping them: up to an End of Option List, each must fit, and MSS,
         * Window Scale, SACK Permitted and Timestamps must have their fixed length.
         */
        private fun checkOptions(buffer: ByteBuffer, from: Int, to: Int) {
            var at = from
            while (at < to) {
                val kind = buffer.get(at++).toInt() and 0xFF
                if (kind == TcpConstants.OPT_KIND_EOL) break
                if (kind == TcpConstants.OPT_KIND_NOP) continue
                if (at >= to) {
                    throw IllegalArgumentException("Buffer underflow: cannot read option length for kind $kind.")
                }
                val length = buffer.get(at++).toInt() and 0xFF
                if (length < 2) {
                    throw IllegalArgumentException("Invalid option length $length for kind $kind (must be >= 2).")
                }
                val dataBytesLength = length - 2
                if (to - at < dataBytesLength) {
                    throw IllegalArgumentException("Buffer underflow: option kind $kind, length $length, needs $dataBytesLength data bytes, found ${to - at}.")
                }
                val expected = when (kind) {
                    TcpConstants.OPT_KIND_MSS -> TcpConstants.OPT_LEN_MSS
                    TcpConstants.OPT_KIND_WINDOW_SCALE -> TcpConstants.OPT_LEN_WINDOW_SCALE
                    TcpConstants.OPT_KIND_SACK_PERMITTED -> TcpConstants.OPT_LEN_SACK_PERMITTED
                    TcpConstants.OPT_KIND_TIMESTAMP -> TcpConstants.OPT_LEN_TIMESTAMP
                    else -> length
                }
                if (length != expected) {
                    throw IllegalArgumentException("Option kind $kind length mismatch.")
                }
                at += dataBytesLength
            }
        }
    }
}
