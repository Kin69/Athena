package com.kin.athena.service.vpn.network.util

object PacketUtil {
    var packetId: Int = 0
        get() = field++
        private set

    // The sum of the 16-bit words from offset to end, for checksum
    fun sum(data: ByteArray, offset: Int, end: Int): Long {
        var sum = 0L
        for (i in offset until end) {
            val byte = data[i].toInt() and 0xFF
            sum += if ((i - offset) % 2 == 0) byte shl 8 else byte
        }
        return sum
    }

    fun checksum(data: ByteArray, offset: Int, end: Int, initial: Long = 0): Int {
        var sum = initial + sum(data, offset, end)
        while (sum shr 16 > 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }
}
