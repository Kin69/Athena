package com.kin.athena.service.vpn.network.transport.udp


import org.xbill.DNS.*;
import com.kin.athena.service.vpn.network.transport.ip.IpHeader

/** The answer to a query for a blocked name: it has no record of the type asked for. */
fun soarResponse(udpData: ByteArray): ByteArray {
    val query = Message(udpData)
    val response = Message(query.header.id)
    response.header.opcode = query.header.opcode
    response.header.setFlag(Flags.QR.toInt())
    response.header.setFlag(Flags.RA.toInt())
    if (query.header.getFlag(Flags.RD.toInt())) response.header.setFlag(Flags.RD.toInt())
    if (query.header.getFlag(Flags.CD.toInt())) response.header.setFlag(Flags.CD.toInt())

    val opts = query.getSection(Section.ADDITIONAL).filterIsInstance<OPTRecord>()
    if (query.header.getCount(Section.QUESTION) != 1 || opts.size > 1) {
        response.header.rcode = Rcode.FORMERR
        return response.toWire()
    }
    response.addRecord(query.question, Section.QUESTION)

    // Athena's own OPT, not the app's. An unknown EDNS version gets BADVERS, whose upper bits are in the OPT.
    val opt = opts.firstOrNull()
    val badVersion = opt != null && opt.version > 0
    if (opt != null) {
        response.addRecord(OPTRecord(EDNS_PAYLOAD_SIZE, if (badVersion) Rcode.BADVERS shr 4 else 0, 0, opt.flags and ExtendedFlags.DO), Section.ADDITIONAL)
    }
    if (!badVersion) response.addRecord(createSOAResponse(query.question.name), Section.AUTHORITY)
    return response.toWire()
}

fun handleDnsResponse(requestPacket: UDPModel, ipHeader: IpHeader, responsePayload: ByteArray): ByteArray {
    return createResponsePacket(ipHeader, requestPacket, responsePayload)
}

private const val EDNS_PAYLOAD_SIZE = 1232

// The zone is the blocked name itself
private fun createSOAResponse(name: Name): SOARecord {
    val NEGATIVE_CACHE_TTL_SECONDS = 5L

    return SOARecord(
        name,
        DClass.IN,
        NEGATIVE_CACHE_TTL_SECONDS,
        name,
        name,
        0,
        0,
        0,
        0,
        NEGATIVE_CACHE_TTL_SECONDS
    )
}
