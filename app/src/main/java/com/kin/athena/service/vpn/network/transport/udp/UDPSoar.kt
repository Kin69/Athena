package com.kin.athena.service.vpn.network.transport.udp


import org.xbill.DNS.*;
import com.kin.athena.service.vpn.network.transport.ip.IpHeader

fun soarResponse(udpData: ByteArray): ByteArray {
    val message = Message(udpData)
    message.header.setFlag(Flags.QR.toInt())
    message.header.rcode = Rcode.NOERROR
    message.addRecord(createSOAResponse(), Section.AUTHORITY)
    return message.toWire()
}

fun handleDnsResponse(requestPacket: UDPModel, ipHeader: IpHeader, responsePayload: ByteArray): ByteArray {
    return createResponsePacket(ipHeader, requestPacket, responsePayload)
}

private fun createSOAResponse(): SOARecord {
    val NEGATIVE_CACHE_TTL_SECONDS = 5L
    val name = Name("dnsnet.dnsnet.invalid.")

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
