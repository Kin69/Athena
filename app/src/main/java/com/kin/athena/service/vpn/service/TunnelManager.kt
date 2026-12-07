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
 * You should hinave received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package com.kin.athena.service.vpn.service

import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import com.kin.athena.service.firewall.handler.RuleHandler
import com.kin.athena.service.firewall.handler.filterPacket
import com.kin.athena.service.firewall.model.FirewallResult
import com.kin.athena.service.vpn.network.transport.tcp.TCPFlag
import com.kin.athena.service.vpn.network.transport.tcp.TCPHeader
import com.kin.athena.service.vpn.network.transport.udp.toUDPHeader
import com.kin.athena.service.vpn.network.transport.udp.extractUDPData
import com.kin.athena.service.vpn.network.transport.udp.handleDnsResponse
import com.kin.athena.service.vpn.network.transport.icmp.toICMPPacket
import com.kin.athena.service.vpn.network.transport.ip.IpHeader
import com.kin.athena.service.vpn.network.transport.ip.toIpHeader
import com.kin.athena.service.vpn.network.transport.dns.DNSModel
import com.kin.athena.service.vpn.network.transport.dns.toDNSModel
import com.kin.athena.service.vpn.network.transport.udp.soarResponse
import com.kin.athena.service.vpn.network.util.NetworkConstants
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder

class TunnelManager(
    private val ruleHandler: RuleHandler,
    private val dnsServerV4: String = "9.9.9.9",
    // IPv6 that reaches the tun is filtered and forwarded like IPv4, or refused
    private val forwardIpv6: Boolean = false,
    // The TLS server name checks, see setServerNames
    private var serverNames: Int = 0
) {

    private var contextPtr: Long = 0
    private val lock = Any()
    private var isReleased = false
    private var hasNetworkDns6 = false

    /**
     * Told on the tunnel thread when a DNS query that the engine forwarded at sentAt (SystemClock.uptimeMillis)
     * got no answer and the DNS server has answered nothing since it was sent (answered false), or when answers come
     * again after that (answered true).
     */
    @Volatile
    var upstreamDnsListener: ((answered: Boolean, sentAt: Long) -> Unit)? = null

    /**
     * Told on the tunnel thread when the engine wrote the RSTs asked for by [resetSessionsBefore]: [reset] TCP
     * connections created before [before] got one, at [doneAt] (all SystemClock.uptimeMillis).
     */
    @Volatile
    var resetBeforeListener: ((before: Long, reset: Int, doneAt: Long) -> Unit)? = null

    /**
     * Protects an upstream socket of the engine from the VPN (VpnService.protect), called on the tunnel thread for
     * every socket: Athena is inside its own VPN. Returns false if it could not.
     */
    @Volatile
    var socketProtector: ((fd: Int) -> Boolean)? = null


    fun initialize(): Boolean {
        contextPtr = jni_init()
        Logger.debug { "[Engine] jni_init -> ${if (contextPtr != 0L) "ok" else "failed"}" }
        if (contextPtr != 0L) {
            // Set DNS servers in native code
            jni_set_dns_servers(contextPtr, dnsServerV4)
            jni_set_ipv6(contextPtr, forwardIpv6)
            jni_set_server_names(contextPtr, serverNames)
        }
        return contextPtr != 0L
    }
    
    fun start(logLevel: Int) {
        Logger.debug { "[Engine] start logLevel=$logLevel initialized=${contextPtr != 0L}" }
        if (contextPtr != 0L) {
            jni_start(contextPtr, logLevel)
        }
    }
    
    fun run(tunFd: Int) {
        if (contextPtr != 0L) {
            val startedAt = SystemClock.uptimeMillis()
            Logger.debug { "[Engine] jni_run fd=$tunFd on ${Thread.currentThread().name}" }
            jni_run(contextPtr, tunFd)
            Logger.debug { "[Engine] jni_run fd=$tunFd exited after ${SystemClock.uptimeMillis() - startedAt} ms" }
        } else {
            Logger.debug { "[Engine] run fd=$tunFd skipped: not initialized" }
        }
    }
    
    fun stop() {
        Logger.debug { "[Engine] stop initialized=${contextPtr != 0L}" }
        if (contextPtr != 0L) {
            jni_stop(contextPtr)
        }
    }
    
    fun done() {
        Logger.debug { "[Engine] done initialized=${contextPtr != 0L}" }
        if (contextPtr != 0L) {
            jni_done(contextPtr)
            contextPtr = 0L
        }
    }
    /**
     * Asks the packet thread to reset every TCP connection and free all sessions, and returns at once. The packet
     * thread does it at the top of its event loop, where it uses no session, so the caller never waits for it.
     */
    fun clearSessions() {
        synchronized(lock) {
            try {
                if (isReleased) {
                    Logger.warn("Cannot clear sessions: TunnelManager has been released")
                    return
                }
                val contextPtrSnapshot = contextPtr
                if (contextPtrSnapshot != 0L) {
                    Logger.debug { "[Engine] clearSessions by ${Logger.caller()} on ${Thread.currentThread().name}: handed to the packet thread" }
                    jni_clear_sessions(contextPtrSnapshot)
                } else {
                    Logger.warn("Cannot clear sessions: TunnelManager not properly initialized")
                }
            } catch (e: UnsatisfiedLinkError) {
                Logger.error("Native library unavailable for clearSessions: ${e.message}")
            } catch (e: Exception) {
                Logger.error("Error in clearSessions: ${e.message}", e)
            }
        }
    }

    /**
     * Asks the packet thread to reset the TCP connections of [uids] (an RST to the app, as for a clear) and keep all
     * other sessions. Returns at once, like [clearSessions].
     */
    fun resetSessions(uids: IntArray) {
        if (uids.isEmpty()) return
        synchronized(lock) {
            try {
                if (isReleased) {
                    Logger.warn("Cannot reset sessions: TunnelManager has been released")
                    return
                }
                val contextPtrSnapshot = contextPtr
                if (contextPtrSnapshot != 0L) {
                    Logger.debug { "[Engine] resetSessions of ${uids.size} uids by ${Logger.caller()}: handed to the packet thread" }
                    jni_reset_sessions(contextPtrSnapshot, uids)
                } else {
                    Logger.warn("Cannot reset sessions: TunnelManager not properly initialized")
                }
            } catch (e: UnsatisfiedLinkError) {
                Logger.error("Native library unavailable for resetSessions: ${e.message}")
            } catch (e: Exception) {
                Logger.error("Error in resetSessions: ${e.message}", e)
            }
        }
    }

    /**
     * Asks the packet thread to reset the TCP connections opened before [before] (SystemClock.uptimeMillis, the same
     * clock as the engine's) and keep the newer ones. Returns at once, like [clearSessions].
     */
    fun resetSessionsBefore(before: Long) {
        synchronized(lock) {
            try {
                if (isReleased) {
                    Logger.warn("Cannot reset sessions: TunnelManager has been released")
                    return
                }
                val contextPtrSnapshot = contextPtr
                if (contextPtrSnapshot != 0L) {
                    Logger.debug { "[Engine] resetSessionsBefore ${SystemClock.uptimeMillis() - before} ms ago by ${Logger.caller()}: handed to the packet thread" }
                    jni_reset_sessions_before(contextPtrSnapshot, before)
                } else {
                    Logger.warn("Cannot reset sessions: TunnelManager not properly initialized")
                }
            } catch (e: UnsatisfiedLinkError) {
                Logger.error("Native library unavailable for resetSessionsBefore: ${e.message}")
            } catch (e: Exception) {
                Logger.error("Error in resetSessionsBefore: ${e.message}", e)
            }
        }
    }

    /**
     * Sends the queries to the VPN's DNS address to [dns] on sockets bound to the network with
     * [networkHandle] (Network.getNetworkHandle) instead of to the fixed DNS server, or to the fixed DNS server again
     * when [dns] is null. [captive]: the engine lowers the TTLs of the answers (a captive portal's must not outlive the
     * sign-in). Takes effect at once, also for queries not answered yet. Any thread.
     */
    fun setNetworkDns(dns: InetAddress?, networkHandle: Long, captive: Boolean) {
        synchronized(lock) {
            try {
                if (isReleased) return
                val contextPtrSnapshot = contextPtr
                if (contextPtrSnapshot != 0L) {
                    // The engine keeps one per IP version, and the IPv4 one wins: the old one goes first
                    if (hasNetworkDns6 && dns !is Inet6Address) {
                        jni_set_network_dns6(contextPtrSnapshot, null, 0, 0L, false)
                        hasNetworkDns6 = false
                    }
                    val address = (dns as? Inet4Address)?.let { ByteBuffer.wrap(it.address).order(ByteOrder.BIG_ENDIAN).int } ?: 0
                    jni_set_network_dns(contextPtrSnapshot, address, if (address != 0) networkHandle else 0L, captive)
                    if (dns is Inet6Address) {
                        jni_set_network_dns6(contextPtrSnapshot, dns.address, dns.scopeId, networkHandle, captive)
                        hasNetworkDns6 = true
                    }
                }
            } catch (e: UnsatisfiedLinkError) {
                Logger.error("Native library unavailable for setNetworkDns: ${e.message}")
            } catch (e: Exception) {
                Logger.error("Error in setNetworkDns: ${e.message}", e)
            }
        }
    }

    /**
     * The TLS server name checks of the engine, [SERVER_NAME_CHECK] and the other bits, 0 = none. New connections
     * follow it at once. Any thread.
     */
    fun setServerNames(mode: Int) {
        synchronized(lock) {
            try {
                serverNames = mode
                if (isReleased || contextPtr == 0L) return
                Logger.debug { "[Engine] Server name checks: mode $mode" }
                jni_set_server_names(contextPtr, mode)
            } catch (e: UnsatisfiedLinkError) {
                Logger.error("Native library unavailable for setServerNames: ${e.message}")
            }
        }
    }

    // Called by the native engine on the tunnel thread (cpp/athena.c check_host_name): true when the host name in the
    // first bytes of a connection of uid to destination is blocked, the TLS server name of its ClientHello
    // (onServerName) or the host of its plain-HTTP request (onHttpHost). An error lets it through, the connection
    // itself was allowed.
    private fun onServerName(name: String, uid: Int, destination: ByteArray, destinationPort: Int, sourcePort: Int): Boolean =
        isHostNameBlocked(name, uid, destination, destinationPort, sourcePort, http = false)

    private fun onHttpHost(host: String, uid: Int, destination: ByteArray, destinationPort: Int, sourcePort: Int): Boolean =
        isHostNameBlocked(host, uid, destination, destinationPort, sourcePort, http = true)

    private fun isHostNameBlocked(name: String, uid: Int, destination: ByteArray, destinationPort: Int, sourcePort: Int, http: Boolean): Boolean {
        return try {
            ruleHandler.isHostNameBlocked(name, uid, destination, destinationPort, sourcePort, http)
        } catch (e: Exception) {
            Logger.error("Error checking the ${if (http) "HTTP host" else "server name"} $name: ${e.message}", e)
            false
        }
    }

    // A blocked A or AAAA query: the engine looks the name up itself, so connections to its addresses are blocked too
    // ([SERVER_NAME_ADDRESSES]). Tunnel thread.
    private fun resolveBlocked(query: ByteArray) {
        if (serverNames and SERVER_NAME_ADDRESSES == 0 || contextPtr == 0L) return
        jni_resolve_blocked(contextPtr, query)
    }

    // Called by the native engine on the tunnel thread: true when the connection of uid (-1 = unknown) to destination,
    // an address of the blocked name, is blocked ([SERVER_NAME_ADDRESSES]). An error lets it through.
    private fun onBlockedAddress(name: String, uid: Int, protocol: Int, source: ByteArray, sourcePort: Int, destination: ByteArray, destinationPort: Int): Boolean {
        return try {
            ruleHandler.isBlockedNameAddress(name, uid, protocol, source, sourcePort, destination, destinationPort)
        } catch (e: Exception) {
            Logger.error("Error checking an address of $name: ${e.message}", e)
            false
        }
    }

    // Called by the native engine on the tunnel thread, see upstreamDnsListener
    private fun onUpstreamDns(answered: Boolean, sentAt: Long) {
        try {
            upstreamDnsListener?.invoke(answered, sentAt)
        } catch (e: Exception) {
            Logger.error("Error handling the upstream DNS state: ${e.message}", e)
        }
    }

    // Called by the native engine on the tunnel thread, see socketProtector. Without a protector the engine must not
    // use the socket, its traffic would loop back into the tunnel.
    private fun protectSocket(fd: Int): Boolean {
        return try {
            socketProtector?.invoke(fd) ?: false
        } catch (e: Exception) {
            Logger.error("Error protecting socket $fd: ${e.message}", e)
            false
        }
    }

    // Called by the native engine on the tunnel thread, see resetBeforeListener
    private fun onResetBeforeDone(before: Long, reset: Int, doneAt: Long) {
        try {
            resetBeforeListener?.invoke(before, reset, doneAt)
        } catch (e: Exception) {
            Logger.error("Error handling the end of a reset: ${e.message}", e)
        }
    }

    /**
     * Returns [TCP_DROP] to drop the packet. Otherwise it is allowed, and the value is the uid that owns a new
     * connection (a SYN), which the engine keeps with the session, or -1 (unknown, or not a SYN).
     */
    private fun onTcpPacketReceived(data: ByteArray, length: Int, direction: String): Int {
        return try {
            val ipHeader = data.toIpHeader(length)
            require(ipHeader.protocol == NetworkConstants.TCP_PROTOCOL) { "Not TCP" }
            val tcpHeader = TCPHeader.fromByteBuffer(data.payload(ipHeader, length))

            val isSynPacket = tcpHeader.flags.contains(TCPFlag.SYN) && !tcpHeader.flags.contains(TCPFlag.ACK)
            // The engine asks only about a SYN
            if (ipHeader.version == 6 && !isSynPacket) return TCP_DROP

            val (allowed, uid) = filterPacket(tcpHeader, ipHeader, ruleHandler, bypassCheck = !isSynPacket)
            when {
                !allowed -> TCP_DROP
                isSynPacket && uid >= 0 -> uid
                else -> UID_UNKNOWN
            }
        } catch (e: Exception) {
            Logger.error("Error filtering TCP packet, dropped: ${e.message}")
            // Headers only (first 60 bytes), never the payload
            Logger.debug {
                "[Pkt] $direction TCP headers: " +
                    data.take(minOf(length, 60)).joinToString(" ") { "%02x".format(it) }
            }
            TCP_DROP
        }
    }

    private fun onUdpPacketReceived(data: ByteArray, length: Int, direction: String): Boolean {
        return try {
            val ipHeader = data.toIpHeader(length)
            require(ipHeader.protocol == NetworkConstants.UDP_PROTOCOL) { "Not UDP" }
            val udpBuffer = data.payload(ipHeader, length)
            val udpHeader = udpBuffer.toUDPHeader()

            val isDnsPacket = udpHeader.destinationPort == 53
            var udpData: ByteArray? = null
            val dnsModel: DNSModel? = if (isDnsPacket) {
                try {
                    udpData = udpHeader.extractUDPData(udpBuffer)
                    ByteBuffer.wrap(udpData).toDNSModel()
                } catch (e: Exception) {
                    Logger.debug { "[Pkt] $direction failed to parse DNS query: ${e.message}" }
                    null
                }
            } else null

            // Without a name the blocklists cannot judge it
            if (isDnsPacket && dnsModel == null && ipHeader.version == 6) return false

            val (allowed, uid, firewallResult) = filterPacket(udpHeader, ipHeader, ruleHandler, dnsModel)
            if (allowed && dnsModel != null) rememberQuery(udpHeader.sourcePort, dnsModel.transactionId, uid)
            if (firewallResult == FirewallResult.DNS_BLOCKED && udpData != null) {
                val response = handleDnsResponse(udpHeader, ipHeader, soarResponse(udpData))
                if (contextPtr != 0L) {
                    jni_send_complete_packet(contextPtr, response)
                    resolveBlocked(udpData)
                }
                Logger.debug { "[Pkt] $direction DNS sent SOAR response for a blocked domain, ${response.size} bytes" }
            }
            allowed
        } catch (e: Exception) {
            Logger.error("Error filtering UDP packet, dropped: ${e.message}")
            false
        }
    }

    /**
     * A DNS query that an app sent over TCP to port 53, of the VPN's DNS address or of any other server: [data] is an
     * IPv4 or IPv6 and TCP header of the app's connection, then the query without its 2-byte length. Decided with the
     * rules of a query over UDP. Returns an empty array to forward it, the answer for a blocked name, or null to drop it.
     */
    private fun onTcpDnsQuery(data: ByteArray, length: Int, direction: String): ByteArray? {
        return try {
            val ipHeader = data.toIpHeader(length)
            require(ipHeader.protocol == NetworkConstants.TCP_PROTOCOL) { "Not TCP" }
            val tcpHeader = TCPHeader.fromByteBuffer(data.payload(ipHeader, length))
            val query = data.copyOfRange(ipHeader.headerLength + TCP_HEADER_LENGTH, length)
            val dnsModel: DNSModel? = try {
                ByteBuffer.wrap(query).toDNSModel()
            } catch (e: Exception) {
                Logger.debug { "[Pkt] $direction failed to parse DNS query over TCP: ${e.message}" }
                null
            }

            val (_, _, firewallResult) = filterPacket(tcpHeader, ipHeader, ruleHandler, dnsModel)
            when (firewallResult) {
                FirewallResult.ACCEPT -> FORWARD
                FirewallResult.DNS_BLOCKED -> soarResponse(query).also {
                    Logger.debug { "[Pkt] $direction DNS over TCP answered a blocked domain, ${it.size} bytes" }
                    resolveBlocked(query)
                }
                else -> null
            }
        } catch (e: Exception) {
            Logger.error("Error filtering a DNS query over TCP, dropped: ${e.message}")
            null
        }
    }

    /**
     * Asked by the engine on the tunnel thread about an upstream DNS answer that points at other names, before it goes
     * to the app (CNAME uncloaking, cpp/protocols/dns.c). [names]: the address the app sent the query to, the queried
     * name, then the CNAME, DNAME and HTTPS/SVCB targets, one per line. [uid] -1: the app of the query from
     * [sourcePort] with DNS id [id]. Returns the index of the blocked target, and the app gets the blocked answer, or -1.
     */
    private fun onDnsAnswer(names: String, uid: Int, protocol: Int, sourcePort: Int, id: Int): Int {
        return try {
            val lines = names.split('\n')
            if (lines.size < 3) return -1
            val targets = lines.subList(2, lines.size)
            val blocked = ruleHandler.blockedAnswerTarget(lines[1], targets)
            if (blocked >= 0) {
                val owner = if (uid >= 0) uid else queryUid(sourcePort, id)
                ruleHandler.logBlockedAnswer(lines[1], targets[blocked], owner, protocol, lines[0], sourcePort, id)
            }
            blocked
        } catch (e: Exception) {
            Logger.error("Error checking a DNS answer, passed on: ${e.message}")
            -1
        }
    }

    // The uids of the last allowed DNS queries by source port and DNS id, for onDnsAnswer. Tunnel thread only.
    private val queryKeys = LongArray(QUERY_SLOTS) { -1L }
    private val queryUids = IntArray(QUERY_SLOTS)

    private fun querySlot(key: Long): Int = ((key * -0x61c8864680b583ebL) ushr (64 - QUERY_SLOT_BITS)).toInt()

    private fun rememberQuery(sourcePort: Int, id: Int, uid: Int) {
        val key = (sourcePort.toLong() shl 16) or (id.toLong() and 0xFFFF)
        val slot = querySlot(key)
        queryKeys[slot] = key
        queryUids[slot] = uid
    }

    private fun queryUid(sourcePort: Int, id: Int): Int {
        val key = (sourcePort.toLong() shl 16) or (id.toLong() and 0xFFFF)
        val slot = querySlot(key)
        return if (queryKeys[slot] == key) queryUids[slot] else UID_UNKNOWN
    }

    private fun onIcmpPacketReceived(data: ByteArray, length: Int, direction: String): Boolean {
        return try {
            val ipHeader = data.toIpHeader(length)
            val icmp = if (ipHeader.version == 6) NetworkConstants.ICMPV6_PROTOCOL else NetworkConstants.ICMP_PROTOCOL
            require(ipHeader.protocol == icmp) { "Not ICMP" }
            val icmpPacket = data.payload(ipHeader, length).toICMPPacket()

            filterPacket(icmpPacket, ipHeader, ruleHandler).first
        } catch (e: Exception) {
            Logger.error("Error filtering ICMP packet, dropped: ${e.message}")
            false
        }
    }

    // The TCP, UDP or ICMP header and what follows it
    private fun ByteArray.payload(ipHeader: IpHeader, length: Int): ByteBuffer {
        return ByteBuffer.wrap(this, ipHeader.headerLength, length - ipHeader.headerLength).slice()
    }

    fun release() {
        Logger.debug { "[Engine] release released=$isReleased initialized=${contextPtr != 0L}" }
        synchronized(lock) {
            if (!isReleased) {
                isReleased = true
                val contextPtrSnapshot = contextPtr
                if (contextPtrSnapshot != 0L) {
                    try {
                        stop()
                        done()
                    } catch (e: UnsatisfiedLinkError) {
                        Logger.error("Native library unavailable during release: ${e.message}")
                    } catch (e: Exception) {
                        Logger.error("Error during TunnelManager release: ${e.message}", e)
                    } finally {
                        contextPtr = 0L
                    }
                    Logger.info("TunnelManager resources released")
                } else {
                    Logger.info("TunnelManager was already released or not initialized")
                }
            }
        }
    }


    private external fun jni_init(): Long
    private external fun jni_start(context: Long, loglevel: Int)
    private external fun jni_run(context: Long, tun: Int)
    private external fun jni_stop(context: Long)
    private external fun jni_done(context: Long)
    private external fun jni_clear_sessions(context: Long)
    private external fun jni_reset_sessions(context: Long, uids: IntArray)
    private external fun jni_reset_sessions_before(context: Long, before: Long)
    private external fun jni_set_ipv6(context: Long, forward: Boolean)
    private external fun jni_set_dns_servers(context: Long, dnsV4: String)
    private external fun jni_set_network_dns(context: Long, dnsV4: Int, networkHandle: Long, captive: Boolean)
    private external fun jni_set_network_dns6(context: Long, dnsV6: ByteArray?, scopeId: Int, networkHandle: Long, captive: Boolean)
    private external fun jni_send_complete_packet(context: Long, packetData: ByteArray)
    private external fun jni_set_server_names(context: Long, mode: Int)
    private external fun jni_resolve_blocked(context: Long, query: ByteArray)

    companion object {
        // Return values of onTcpPacketReceived, TCP_FILTER_DROP in athena.h
        private const val TCP_DROP = -2
        private const val UID_UNKNOWN = -1
        // Return value of onTcpDnsQuery: the query goes to the DNS server
        private val FORWARD = ByteArray(0)
        // The TCP header in front of a query for onTcpDnsQuery has no options
        private const val TCP_HEADER_LENGTH = 20

        // Remembered DNS queries, see rememberQuery
        private const val QUERY_SLOT_BITS = 9
        private const val QUERY_SLOTS = 1 shl QUERY_SLOT_BITS

        // setServerNames bits, SNI_CHECK and the others in athena.h. The TLS server name of an app's TCP connection is
        // checked against the DNS rules before its data goes upstream:
        const val SERVER_NAME_CHECK = 1
        // and a connection to port 443 that no DNS answer explains connects upstream only once it is checked
        const val SERVER_NAME_EARLY = 2
        // and a QUIC Initial to such an address is refused, so the app uses TCP
        const val SERVER_NAME_QUIC = 4
        // Connections to the addresses of blocked names are blocked when nothing names their server (no TLS server
        // name or plain-HTTP host, UDP without a QUIC server name): the engine looks blocked names up itself to learn
        // them. Independent of the bits above.
        const val SERVER_NAME_ADDRESSES = 8

        init {
            System.loadLibrary("athena")
        }
    }
}