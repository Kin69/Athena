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

package com.kin.athena.service.firewall.handler

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Process
import androidx.core.content.ContextCompat
import androidx.core.content.ContextCompat.registerReceiver
import com.kin.athena.BuildConfig
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.extensions.nat64IPv4
import com.kin.athena.core.utils.extensions.toIp
import com.kin.athena.data.service.ConnectionStateManager
import com.kin.athena.data.service.NetworkManager
import com.kin.athena.data.service.ScreenStateManager
import com.kin.athena.data.service.ScreenStateReceiver
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.usecase.log.LogUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.firewall.model.FireWallModel
import com.kin.athena.service.firewall.model.FirewallResult
import com.kin.athena.service.firewall.rule.AppRule
import com.kin.athena.service.firewall.rule.CustomDomainRule
import com.kin.athena.service.firewall.rule.DNSRule
import com.kin.athena.service.firewall.rule.FilterRule
import com.kin.athena.service.firewall.rule.FirewallRule
import com.kin.athena.service.firewall.rule.HTTPRule
import com.kin.athena.service.firewall.rule.LogRule
import com.kin.athena.service.firewall.rule.ScreenRule
import com.kin.athena.service.firewall.stats.BlockCounter
import com.kin.athena.service.firewall.stats.PauseController
import com.kin.athena.service.firewall.utils.isLocalIp
import com.kin.athena.service.vpn.network.transport.dns.DNSModel
import com.kin.athena.service.vpn.service.VpnConnectionServer
import com.kin.athena.service.vpn.network.util.NetworkConstants
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.io.Serializable
import javax.inject.Inject

class RuleHandler @Inject constructor(
    private val rules: List<FirewallRule>,
    private val logUseCases: LogUseCases,
    private val preferencesUseCases: PreferencesUseCases,
    private val connectionStateManager: ConnectionStateManager,
    private val blockCounter: BlockCounter,
    private val pauseController: PauseController,
    @ApplicationContext private val context: Context
) {
    var allowLocal = false
    // Set on the network thread, read on the tunnel thread, see setCaptiveSignIn
    @Volatile
    private var captiveSignIn = false
    // Debug builds only: one decision log per flow and result, see logDecision
    private val decisionLog = Logger.Throttle()
    // All but the last, the log
    private val filterRules = rules.dropLast(1)
    private val customDomainRule = rules.filterIsInstance<CustomDomainRule>().firstOrNull()
    private val dnsRule = rules.filterIsInstance<DNSRule>().firstOrNull()
    // Debug builds only: the last answers blocked for a name they point at, see recentAnswerBlocks
    private val answerBlocks = ArrayDeque<AnswerBlock>()

    init {
        // Network changes are followed by ConnectionStateManager while the tunnel runs
        val screenStateReceiver = ScreenStateReceiver()
        val intentFilter = IntentFilter().apply { addAction(Intent.ACTION_SCREEN_OFF); addAction(Intent.ACTION_SCREEN_ON) }

        registerReceiver(context, screenStateReceiver, intentFilter, ContextCompat.RECEIVER_NOT_EXPORTED)

        CoroutineScope(Dispatchers.IO).launch {
            preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { settings ->
                   allowLocal = settings.allowLocal
                   Logger.debug { "[Rules] allowLocal=${settings.allowLocal}, rules=${rules.map { it.javaClass.simpleName }}" }
                }
            )
        }
        
        rules.filterIsInstance<CustomDomainRule>().forEach { customDomainRule ->
            customDomainRule.setRuleHandler(this)
        }
    }

    suspend fun updateBlocklist(progressCallback: (suspend (Int) -> Unit)? = null) {
        Logger.debug { "[Rules] Updating the DNS blocklist" }
        rules.filterIsInstance<DNSRule>().forEach {
            it.updateBlocklist(progressCallback)
        }
    }

    fun updateLogs(enabled: Boolean) {
        Logger.debug { "[Rules] Packet logs enabled=$enabled" }
        rules.filterIsInstance<LogRule>().forEach {
            it.updateLogStatus(enabled)
        }
    }
    
    fun setDnsBlocking(enabled: Boolean) {
        Logger.debug { "[Rules] DNS blocking enabled=$enabled" }
        rules.filterIsInstance<DNSRule>().forEach { dnsRule ->
            if (enabled) {
                dnsRule.enableDnsBlocking()
            } else {
                dnsRule.disableDnsBlocking()
            }
        }
    }
    
    fun isDnsBlockingEnabled(): Boolean {
        return rules.filterIsInstance<DNSRule>().firstOrNull()?.isDnsBlockingEnabled() ?: false
    }

    fun setCustomDomainRules(enabled: Boolean) {
        Logger.debug { "[Rules] Custom domain rules enabled=$enabled" }
        rules.filterIsInstance<CustomDomainRule>().forEach { customDomainRule ->
            if (enabled) {
                customDomainRule.enableCustomDomainRules()
            } else {
                customDomainRule.disableCustomDomainRules()
            }
        }
    }
    
    /**
     * While the underlying network is a captive portal that answers DNS itself ([active]), the DNS blocklists and
     * "Block port 80" are skipped: the sign-in page may need a listed domain, and portals redirect plain HTTP to it.
     * The per-app rules, the IP rules and the user's own domain lists still apply.
     */
    fun setCaptiveSignIn(active: Boolean) {
        if (captiveSignIn == active) return
        captiveSignIn = active
        Logger.debug { "[Rules] Wi-Fi sign-in: DNS blocklists and port 80 blocking ${if (active) "skipped" else "apply again"}" }
    }

    fun isCustomDomainRulesEnabled(): Boolean {
        return rules.filterIsInstance<CustomDomainRule>().firstOrNull()?.isCustomDomainRulesEnabled() ?: false
    }

    fun updateScreenSetting() {
        Logger.debug { "[Rules] Reloading the screen-off rules" }
        rules.filterIsInstance<ScreenRule>().forEach {
            it.updateRules()
        }
    }

    fun updateHttpSettings() {
        Logger.debug { "[Rules] Reloading the HTTP rules" }
        rules.filterIsInstance<HTTPRule>().forEach {
            it.updateHTTPStatus()
        }
    }

    /** Reloads the app and IP rules. The returned jobs complete once the app rules are loaded. */
    fun updateAppRules(updatedApplication: Application? = null): List<Job> {
        Logger.debug { "[Rules] Reloading app and IP rules${updatedApplication?.let { " after a change of ${it.packageID}: wifi=${it.internetAccess} cell=${it.cellularAccess}" } ?: ""}" }
        val loading = rules.filterIsInstance<AppRule>().map {
            it.observePackages(updatedApplication)
        }
        // The IP rules also follow their database flow by themselves; reloaded here so a reset after this waits for
        // them too (an IP just blocked is checked against the new list when the app reconnects)
        return loading + rules.filterIsInstance<FilterRule>().map { it.reloadIps() }
    }

    /** The uid the per-app rules enforce for [packageId], or null when it is not installed, see [AppRule.currentUid]. */
    fun currentUid(packageId: String): Int? {
        return rules.filterIsInstance<AppRule>().firstOrNull()?.currentUid(packageId)
    }

    /** The uids that the per-app rules block on [type], see [AppRule.blockedUids]. */
    fun blockedUids(type: NetworkManager.ConnectionType): IntArray {
        return rules.filterIsInstance<AppRule>().firstOrNull()?.blockedUids(type) ?: IntArray(0)
    }

    fun handle(packet: FireWallModel, dnsModel: DNSModel? = null, bypassCheck: Boolean): Triple<Boolean, Int, FirewallResult> {
        if (bypassCheck) {
            return Triple(true, packet.uid, FirewallResult.ACCEPT)
        }

        val nat64 = if (packet.isIPv6) nat64IPv4(packet.destination) else null
        packet.nat64IP = nat64?.toIp()

        if (allowLocal && dnsModel == null) {
            if (isLocalIp(nat64 ?: packet.destination)) {
                if (Logger.isDebug) logDecision(packet, null, FirewallResult.ACCEPT, "local")
                return Triple(true, packet.uid, FirewallResult.ACCEPT)
            }
        }

        // A custom allowlist entry overrides the DNS blocklists, as it overrides the custom blocklist. So does the name of
        // Android's Private DNS server in strict mode, which lists of encrypted DNS servers have: Android can look it up
        // through the VPN's DNS, and in strict mode no name resolves without it.
        val allowlisted = dnsModel != null && (customDomainRule?.isAllowlisted(dnsModel.domainName) == true ||
            isPrivateDnsServer(dnsModel.domainName))
        val signIn = captiveSignIn
        // "Pause filtering" of the service notification: the domain rules are skipped, the app and IP rules apply
        val filteringPaused = pauseController.isPaused
        var result = FirewallResult.ACCEPT
        var decidedBy: FirewallRule? = null
        packet.apply {
            for (rule in filterRules) {
                if (filteringPaused && (rule is DNSRule || rule is CustomDomainRule)) continue
                if ((allowlisted || signIn) && rule is DNSRule) continue
                if (signIn && rule is HTTPRule) continue
                val ruleResult = rule.check(packet, dnsModel, logUseCases, result)
                if (result == FirewallResult.ACCEPT && ruleResult != FirewallResult.ACCEPT) {
                    result = ruleResult
                    decidedBy = rule
                }
            }
        }

        finish(packet, dnsModel, result)
        if (Logger.isDebug) logDecision(packet, dnsModel, result, decidedBy?.javaClass?.simpleName ?: if (allowlisted) "CustomDomainRule(allow)" else "none")
        return Triple(result == FirewallResult.ACCEPT, packet.uid, result)
    }

    /**
     * Logs the verdict (the log rule is the last) and counts a blocked name (the lists' ads and trackers, the user's
     * blocklist) for the service notification. Connections of blocked apps are not counted: it shows those apps.
     */
    private fun finish(packet: FireWallModel, dnsModel: DNSModel?, result: FirewallResult) {
        rules.last().check(packet, dnsModel, logUseCases, result)
        if (result == FirewallResult.DNS_BLOCKED && dnsModel != null) {
            blockCounter.record(packet.uid, dnsModel.domainName.lowercase().trimEnd('.'))
        }
    }

    /**
     * CNAME uncloaking: [targets] are the names an upstream answer to the allowed query for [query] points at (CNAME,
     * DNAME and HTTPS/SVCB targets), checked as a query for them would be. A tracker behind a first-party name
     * (metrics.shop.com CNAME shop.eulerian.net) is blocked like its own name. An allow of [query] (the custom
     * allowlist, an allow rule of the lists, Android's Private DNS server) keeps the answer, an allowed target is not
     * blocked. Returns the index of the first blocked target, or -1. Called on the tunnel thread.
     */
    fun blockedAnswerTarget(query: String, targets: List<String>): Int {
        if (pauseController.isPaused) return -1
        if (customDomainRule?.isAllowlisted(query) == true || isPrivateDnsServer(query)) return -1
        val lists = dnsRule?.takeIf { it.isDnsBlockingEnabled() && !captiveSignIn }
        if (lists?.isAllowed(query) == true) return -1
        for ((i, target) in targets.withIndex()) {
            if (customDomainRule?.isAllowlisted(target) == true) continue
            if (customDomainRule?.isBlocklisted(target) == true || lists?.isBlocked(target) == true) return i
        }
        return -1
    }

    /**
     * Logs the answer for [query] that got the blocked answer because it points at the blocked [target], as a blocked
     * query of [uid] from [sourcePort] to [server] (port 53) would be logged.
     */
    fun logBlockedAnswer(query: String, target: String, uid: Int, protocol: Int, server: String, sourcePort: Int, id: Int) {
        Logger.info("Blocked $query, an alias of $target")
        val packet = FireWallModel(destinationIP = server, destinationPort = 53, sourcePort = sourcePort, protocol = protocol.toByte(), uid = uid)
        val dnsModel = DNSModel(id, 0, 1, 0, 0, 0, query, 0, 1)
        finish(packet, dnsModel, FirewallResult.DNS_BLOCKED)
        if (Logger.isDebug) logDecision(packet, dnsModel, FirewallResult.DNS_BLOCKED, "answer($target)")
        if (BuildConfig.DEBUG) {
            synchronized(answerBlocks) {
                if (answerBlocks.size == ANSWER_BLOCKS) answerBlocks.removeFirst()
                answerBlocks.addLast(AnswerBlock(System.currentTimeMillis(), uid, query.lowercase().trimEnd('.'), target))
            }
        }
    }

    /** A DNS answer blocked for a name it points at, see [logBlockedAnswer]. */
    class AnswerBlock(val time: Long, val uid: Int, val name: String, val target: String)

    /** Debug builds only: the last [ANSWER_BLOCKS] answers blocked for a name they point at, oldest first. */
    fun recentAnswerBlocks(): List<AnswerBlock> = synchronized(answerBlocks) { answerBlocks.toList() }

    /**
     * Whether [host], the host name in the first bytes of a TCP connection of [uid], is blocked: the TLS server name of
     * its ClientHello, or with [http] the host a plain-HTTP request asks for (its Host header). Decided by the same domain
     * rules as a DNS query of it: the user's allowlist and blocklist, the DNS blocklists, the Private DNS server and Wi-Fi
     * sign-in exceptions. The per-app and IP rules decided on the connection already. The plain-HTTP captive portal
     * checks are never blocked. A blocked name is logged like a blocked query. Called on the tunnel thread, for apps that
     * skip the VPN's DNS.
     */
    fun isHostNameBlocked(host: String, uid: Int, destination: ByteArray, destinationPort: Int, sourcePort: Int, http: Boolean): Boolean {
        // Athena's own downloads were never subject to the rules. Only domain rules decide here, and filtering is paused.
        if (uid == Process.myUid() || pauseController.isPaused) return false
        val name = host.lowercase().trimEnd('.')
        if (http && name in CAPTIVE_CHECK_HOSTS) return false
        val dnsModel = DNSModel(0, 0, 1, 0, 0, 0, name, 1, 1)
        val packet = FireWallModel(
            destinationIP = destination.toIp(),
            destinationPort = destinationPort,
            sourcePort = sourcePort,
            protocol = NetworkConstants.TCP_PROTOCOL,
            uid = uid,
            destination = destination,
        )
        val (result, decidedBy) = checkName(packet, dnsModel)
        // Allowed names are not logged: the connection itself was
        if (result != FirewallResult.ACCEPT) finish(packet, dnsModel, result)
        if (Logger.isDebug) {
            Logger.debug {
                "[Pkt] ${if (http) "HTTP" else "TLS"} uid=$uid :$sourcePort -> ${packet.destinationIP}:$destinationPort " +
                    "${if (http) "host" else "sni"}=$name -> $result by=$decidedBy"
            }
        }
        return result != FirewallResult.ACCEPT
    }

    /**
     * Whether a connection of [uid] (-1: looked up here) to [destination], an address that the blocked [name] resolved to,
     * is blocked: by the same domain rules as a DNS query of [name] now, so an allowlisted or no longer listed name lets it
     * through. The engine asks only for connections that name no server (no TLS server name, no plain-HTTP host, UDP
     * without a QUIC server name) to addresses that no allowed name shares. A blocked one is logged like a blocked query, with its address. Called on the tunnel
     * thread.
     */
    fun isBlockedNameAddress(name: String, uid: Int, protocol: Int, source: ByteArray, sourcePort: Int, destination: ByteArray, destinationPort: Int): Boolean {
        val packet = FireWallModel(
            destinationIP = destination.toIp(),
            destinationPort = destinationPort,
            sourceIP = source.toIp(),
            sourcePort = sourcePort,
            protocol = protocol.toByte(),
            uid = uid,
            destination = destination,
        )
        if (packet.uid < 0) packet.uid = rules.filterIsInstance<AppRule>().firstOrNull()?.ownerUid(packet) ?: Process.INVALID_UID
        // Athena's own connections were never subject to the rules, nor is the Wi-Fi sign-in
        if (packet.uid == Process.myUid() || captiveSignIn) return false
        val dnsModel = DNSModel(0, 0, 1, 0, 0, 0, name, 1, 1)
        val (result, decidedBy) = checkName(packet, dnsModel)
        if (result != FirewallResult.ACCEPT) {
            Logger.info("Blocked a connection to ${packet.destinationIP}:$destinationPort, an address of $name")
            rules.last().check(packet, dnsModel, logUseCases, result)
        }
        if (Logger.isDebug) {
            Logger.debug { "[Pkt] Address uid=${packet.uid} :$sourcePort -> ${packet.destinationIP}:$destinationPort of $name -> $result by=$decidedBy" }
        }
        return result != FirewallResult.ACCEPT
    }

    // The domain rules on [dnsModel]'s name alone: the user's allowlist and blocklist, the DNS blocklists, the Private DNS
    // server and Wi-Fi sign-in exceptions. Returns the result and, for the debug log, what decided it.
    private fun checkName(packet: FireWallModel, dnsModel: DNSModel): Pair<FirewallResult, String> {
        val name = dnsModel.domainName
        val allowlisted = customDomainRule?.isAllowlisted(name) == true || isPrivateDnsServer(name)
        val signIn = captiveSignIn
        var result = FirewallResult.ACCEPT
        var decidedBy: FirewallRule? = null
        for (rule in filterRules) {
            if (rule !is DNSRule && rule !is CustomDomainRule) continue
            if ((allowlisted || signIn) && rule is DNSRule) continue
            val ruleResult = rule.check(packet, dnsModel, logUseCases, result)
            if (result == FirewallResult.ACCEPT && ruleResult != FirewallResult.ACCEPT) {
                result = ruleResult
                decidedBy = rule
            }
        }
        val by = decidedBy?.javaClass?.simpleName
            ?: if (allowlisted) "CustomDomainRule(allow)" else if (signIn) "none(sign-in)" else "none"
        return result to by
    }

    private fun isPrivateDnsServer(name: String): Boolean {
        val server = connectionStateManager.privateDnsServerName ?: return false
        return name.trimEnd('.').equals(server, ignoreCase = true)
    }

    private fun nat64IPv4(address: ByteArray): ByteArray? {
        val prefix = connectionStateManager.nat64Prefix
        return prefix?.let { address.nat64IPv4(it.rawAddress, it.prefixLength) } ?: address.nat64IPv4(NAT64_PREFIX, 96)
    }

    /**
     * Debug builds only. Called for every checked packet: a TCP SYN, but every UDP packet, so each flow (protocol,
     * source port, destination) is logged once per result and then at most once a minute.
     */
    private fun logDecision(packet: FireWallModel, dnsModel: DNSModel?, result: FirewallResult, decidedBy: String) {
        val protocol = when (packet.protocol) {
            NetworkConstants.TCP_PROTOCOL -> "TCP"
            NetworkConstants.UDP_PROTOCOL -> "UDP"
            NetworkConstants.ICMP_PROTOCOL -> "ICMP"
            else -> packet.protocol.toString()
        }
        val key = "$protocol:${packet.sourcePort}>${packet.destinationIP}:${packet.destinationPort}:$result"
        if (!decisionLog.shouldLog(key)) return
        Logger.debug {
            "[Pkt] $protocol uid=${packet.uid} :${packet.sourcePort} -> ${packet.destinationIP}:${packet.destinationPort}" +
                "${dnsModel?.domainName?.let { " dns=$it" } ?: ""} net=${packet.networkType} -> $result by=$decidedBy"
        }
    }

    private companion object {
        const val ANSWER_BLOCKS = 256

        // 64:ff9b::, the NAT64 prefix every network may use
        val NAT64_PREFIX = byteArrayOf(0, 0x64, 0xFF.toByte(), 0x9B.toByte()).copyOf(16)

        // The plain-HTTP captive portal checks of Android, browsers and other systems. A blocklist entry for one of
        // them must not make an app think the network has no internet, or keep it from finding a portal's sign-in.
        val CAPTIVE_CHECK_HOSTS = setOf(
            "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients1.google.com",
            "clients3.google.com", "clients4.google.com", "www.google.com", "google.com", "play.googleapis.com",
            "www.gstatic.com", "captive.apple.com", "www.apple.com", "detectportal.firefox.com",
            "www.msftconnecttest.com", "www.msftncsi.com", "nmcheck.gnome.org", "connectivity-check.ubuntu.com",
            "network-test.debian.org", "connect.rom.miui.com", "connectivitycheck.platform.hicloud.com",
            "conn1.oppomobile.com", "conn2.oppomobile.com", "cp.cloudflare.com",
        )
    }
}
