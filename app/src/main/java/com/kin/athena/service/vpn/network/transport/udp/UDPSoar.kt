package com.kin.athena.service.vpn.network.transport.udp

import com.kin.athena.service.vpn.network.transport.ip.IpHeader
import java.io.ByteArrayOutputStream

/**
 * The answer to a query for a blocked name: it has no record of the type asked for. NOERROR, the question, and in the
 * authority section the SOA of the name itself, whose minimum is the negative caching time (RFC 2308). A query with an
 * OPT gets Athena's own OPT with the DO bit echoed (RFC 6891 7, RFC 3225 3), an unknown EDNS version BADVERS, and a
 * query without exactly one question or with more than one OPT FORMERR.
 *
 * The query is read as dnsjava 3 read it before, and the answer has the same bytes as its answer had: names follow
 * compression pointers backwards only, the options of an OPT must fit and those dnsjava knows must be valid. A query
 * that cannot be read throws, and is dropped without an answer; with TC set, what could be read is used.
 */
fun soarResponse(udpData: ByteArray): ByteArray {
    val query = DnsQuery.read(udpData)
    // QR and RA; the opcode, RD and CD as asked
    val flags = 0x8000 or (query.flags and OPCODE_MASK) or 0x0080 or (query.flags and (RD or CD))
    val out = ByteArrayOutputStream(512)
    val question = query.question
    if (question == null || query.optTtls.size > 1) {
        out.header(query.id, flags or RCODE_FORMERR, 0, 0, 0)
        return out.toByteArray()
    }

    // Athena's own OPT, not the app's. An unknown EDNS version gets BADVERS, whose upper bits are in the OPT.
    val optTtl = query.optTtls.firstOrNull()
    val badVersion = optTtl != null && (optTtl ushr 16 and 0xFF) > 0
    out.header(query.id, flags, 1, if (badVersion) 0 else 1, if (optTtl != null) 1 else 0)
    out.write(question)
    if (!badVersion) {
        // The zone is the blocked name itself: owner, mname and rname point at the question name (the root is 0)
        val name = if (question[0].toInt() == 0) byteArrayOf(0) else byteArrayOf(0xC0.toByte(), 12)
        out.write(name)
        out.u16(TYPE_SOA)
        out.u16(CLASS_IN)
        out.u32(NEGATIVE_CACHE_TTL_SECONDS)
        out.u16(2 * name.size + 20)
        out.write(name)
        out.write(name)
        repeat(4) { out.u32(0) } // serial, refresh, retry, expire
        out.u32(NEGATIVE_CACHE_TTL_SECONDS)
    }
    if (optTtl != null) {
        out.write(0) // the root
        out.u16(TYPE_OPT)
        out.u16(EDNS_PAYLOAD_SIZE)
        out.write(if (badVersion) RCODE_BADVERS shr 4 else 0)
        out.write(0) // version 0
        out.u16((optTtl and DO).toInt())
        out.u16(0)
    }
    return out.toByteArray()
}

fun handleDnsResponse(requestPacket: UDPModel, ipHeader: IpHeader, responsePayload: ByteArray): ByteArray {
    return createResponsePacket(ipHeader, requestPacket, responsePayload)
}

private const val EDNS_PAYLOAD_SIZE = 1232
private const val NEGATIVE_CACHE_TTL_SECONDS = 5L

private const val OPCODE_MASK = 0x7800
private const val OPCODE_UPDATE = 5
private const val TC = 0x0200
private const val RD = 0x0100
private const val CD = 0x0010
private const val DO = 0x8000L
private const val RCODE_FORMERR = 1
private const val RCODE_BADVERS = 16

private const val TYPE_SOA = 6
private const val TYPE_OPT = 41
private const val TYPE_TSIG = 250
private const val CLASS_IN = 1
private const val MAX_NAME = 255

private const val OPTION_CLIENT_SUBNET = 8
private const val OPTION_COOKIE = 10
private const val OPTION_TCP_KEEPALIVE = 11
private const val OPTION_EXTENDED_ERROR = 15

private fun ByteArrayOutputStream.u16(value: Int) {
    write(value ushr 8 and 0xFF)
    write(value and 0xFF)
}

private fun ByteArrayOutputStream.u32(value: Long) {
    u16((value ushr 16).toInt() and 0xFFFF)
    u16(value.toInt() and 0xFFFF)
}

private fun ByteArrayOutputStream.header(id: Int, flags: Int, questions: Int, authority: Int, additional: Int) {
    u16(id)
    u16(flags)
    u16(questions)
    u16(0)
    u16(authority)
    u16(additional)
}

/** A malformed part of a query. Like dnsjava's WireParseException it is passed over when the query has TC set. */
private class DnsFormatException(message: String) : Exception(message)

/**
 * What [soarResponse] needs of a query: its id and flags, its question (the name uncompressed, type and class) when it
 * has exactly one, and the TTL fields of the OPT records of its additional section.
 */
private class DnsQuery(val id: Int, val flags: Int, val question: ByteArray?, val optTtls: List<Long>) {

    companion object {
        fun read(data: ByteArray): DnsQuery {
            if (data.size < 12) throw DnsFormatException("end of input")
            val input = Input(data)
            val id = input.u16()
            val flags = input.u16()
            val counts = IntArray(4) { input.u16() }
            val update = (flags and OPCODE_MASK) ushr 11 == OPCODE_UPDATE

            val questions = ArrayList<ByteArray>(1)
            val optTtls = ArrayList<Long>(1)
            try {
                repeat(counts[0]) {
                    val name = input.name()
                    input.need(4)
                    questions.add(name + data.copyOfRange(input.pos, input.pos + 4))
                    input.pos += 4
                }
                for (section in 1..3) {
                    for (i in 0 until counts[section]) {
                        input.name()
                        val type = input.u16()
                        input.u16() // class
                        // RFC 2181 8: a TTL with the top bit set counts as 0
                        val ttl = input.u32().let { if (it > 0x7FFFFFFFL) 0L else it }
                        val length = input.u16()
                        if (length == 0 && update && (section == 1 || section == 2)) continue
                        if (input.remaining() < length) throw DnsFormatException("truncated record")
                        val end = input.pos + length
                        if (type == TYPE_OPT) input.options(end)
                        input.pos = end
                        if (section == 3) {
                            if (type == TYPE_OPT) optTtls.add(ttl)
                            if (type == TYPE_TSIG && i != counts[section] - 1) {
                                throw DnsFormatException("TSIG is not the last record in the message")
                            }
                        }
                    }
                }
            } catch (e: DnsFormatException) {
                if (flags and TC == 0) throw e
            }
            return DnsQuery(id, flags, questions.singleOrNull(), optTtls)
        }
    }

    private class Input(val data: ByteArray) {
        var pos = 0

        fun remaining() = data.size - pos

        fun need(n: Int) {
            if (n > remaining()) throw DnsFormatException("end of input")
        }

        fun u8(): Int {
            need(1)
            return data[pos++].toInt() and 0xFF
        }

        fun u16(): Int {
            need(2)
            return (u8() shl 8) or u8()
        }

        fun u32(): Long {
            need(4)
            return (u16().toLong() shl 16) or u16().toLong()
        }

        /** Reads a name and returns it uncompressed. A pointer must point before itself, so a loop ends. */
        fun name(): ByteArray {
            val name = ByteArrayOutputStream(64)
            var saved = -1
            while (true) {
                val length = u8()
                when (length and 0xC0) {
                    0x00 -> {
                        need(length)
                        if (name.size() + 1 + length > MAX_NAME) throw DnsFormatException("name too long")
                        name.write(length)
                        name.write(data, pos, length)
                        pos += length
                        if (length == 0) break
                    }
                    0xC0 -> {
                        val target = ((length and 0x3F) shl 8) + u8()
                        if (target >= pos - 2) throw DnsFormatException("bad compression")
                        if (saved < 0) saved = pos
                        pos = target
                    }
                    else -> throw DnsFormatException("bad label type")
                }
            }
            if (saved >= 0) pos = saved
            return name.toByteArray()
        }

        /** The options of an OPT record up to [end]: each must fit, and those dnsjava knows must be valid. */
        fun options(end: Int) {
            while (pos < end) {
                if (end - pos < 4) throw DnsFormatException("end of input")
                val code = u16()
                val length = u16()
                if (end - pos < length) throw DnsFormatException("truncated option")
                when (code) {
                    OPTION_CLIENT_SUBNET -> clientSubnet(length)
                    OPTION_COOKIE -> if (length < 8 || length in 9..15 || length > 40) {
                        throw DnsFormatException("invalid cookie length")
                    }
                    OPTION_TCP_KEEPALIVE -> if (length != 0 && length != 2) {
                        throw DnsFormatException("invalid tcp keepalive length")
                    }
                    OPTION_EXTENDED_ERROR -> if (length < 2) throw DnsFormatException("end of input")
                }
                pos += length
            }
        }

        // RFC 7871 6: a known family, prefix lengths that fit it, only the address bytes of the source prefix and the
        // bits after it 0. dnsjava reads an IPv4-mapped IPv6 address as IPv4, so one with a source prefix over 32 bits
        // failed with an IllegalArgumentException, even with TC; it still does.
        private fun clientSubnet(length: Int) {
            if (length < 2) throw DnsFormatException("end of input")
            val size = when ((data[pos].toInt() and 0xFF shl 8) or (data[pos + 1].toInt() and 0xFF)) {
                1 -> 4
                2 -> 16
                else -> throw DnsFormatException("unknown address family")
            }
            if (length < 3) throw DnsFormatException("end of input")
            val source = data[pos + 2].toInt() and 0xFF
            if (source > size * 8) throw DnsFormatException("invalid source netmask")
            if (length < 4) throw DnsFormatException("end of input")
            if (data[pos + 3].toInt() and 0xFF > size * 8) throw DnsFormatException("invalid scope netmask")
            val bytes = length - 4
            if (bytes != (source + 7) / 8) throw DnsFormatException("invalid address")
            val address = ByteArray(size)
            System.arraycopy(data, pos + 4, address, 0, bytes)
            val mapped = size == 16 && (0 until 10).all { address[it].toInt() == 0 } &&
                address[10].toInt() == -1 && address[11].toInt() == -1
            if (mapped && source > 32) throw IllegalArgumentException("invalid mask length")
            for (bit in source until size * 8) {
                if (address[bit / 8].toInt() and (0x80 ushr (bit % 8)) != 0) throw DnsFormatException("invalid padding")
            }
        }
    }
}
