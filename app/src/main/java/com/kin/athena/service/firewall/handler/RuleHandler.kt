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
import androidx.core.content.ContextCompat
import androidx.core.content.ContextCompat.registerReceiver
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
        var result = FirewallResult.ACCEPT
        var decidedBy: FirewallRule? = null
        packet.apply {
            for (rule in filterRules) {
                if ((allowlisted || signIn) && rule is DNSRule) continue
                if (signIn && rule is HTTPRule) continue
                val ruleResult = rule.check(packet, dnsModel, logUseCases, result)
                if (result == FirewallResult.ACCEPT && ruleResult != FirewallResult.ACCEPT) {
                    result = ruleResult
                    decidedBy = rule
                }
            }
        }

        rules.last().check(packet, dnsModel, logUseCases, result)
        if (Logger.isDebug) logDecision(packet, dnsModel, result, decidedBy?.javaClass?.simpleName ?: if (allowlisted) "CustomDomainRule(allow)" else "none")
        return Triple(result == FirewallResult.ACCEPT, packet.uid, result)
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
     * Whether [host], the name a plain-HTTP request on a TCP connection of [uid] asks for (its Host header), is blocked,
     * by the same domain rules as a DNS query of it: the user's allowlist and blocklist, the DNS blocklists, the Private
     * DNS server and Wi-Fi sign-in exceptions. The per-app and IP rules decided on the connection already. Captive portal
     * checks are never blocked. A blocked name is logged like a blocked query. Called on the tunnel thread, for apps that
     * skip the VPN's DNS.
     */
    fun isHttpHostBlocked(host: String, uid: Int, destination: ByteArray, destinationPort: Int, sourcePort: Int): Boolean {
        // Athena's own downloads were never subject to the rules
        if (uid == android.os.Process.myUid()) return false
        val name = host.lowercase().trimEnd('.')
        if (name in CAPTIVE_CHECK_HOSTS) return false
        val dnsModel = DNSModel(0, 0, 1, 0, 0, 0, name, 1, 1)
        val packet = FireWallModel(
            destinationIP = destination.toIp(),
            destinationPort = destinationPort,
            sourcePort = sourcePort,
            protocol = NetworkConstants.TCP_PROTOCOL,
            uid = uid,
            destination = destination,
        )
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
        // Allowed names are not logged: the connection itself was
        if (result != FirewallResult.ACCEPT) rules.last().check(packet, dnsModel, logUseCases, result)
        if (Logger.isDebug) {
            Logger.debug {
                "[Pkt] HTTP uid=$uid :$sourcePort -> ${packet.destinationIP}:$destinationPort host=$name -> $result " +
                    "by=${decidedBy?.javaClass?.simpleName ?: if (allowlisted) "CustomDomainRule(allow)" else if (signIn) "none(sign-in)" else "none"}"
            }
        }
        return result != FirewallResult.ACCEPT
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
