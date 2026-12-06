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

package com.kin.athena.service.firewall.rule

import android.util.LruCache
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.extensions.resolveIpToHostnameBlocking
import com.kin.athena.domain.model.Log
import com.kin.athena.domain.usecase.log.LogUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.firewall.model.FireWallModel
import com.kin.athena.service.firewall.model.FirewallResult
import com.kin.athena.service.vpn.network.transport.dns.DNSModel
import com.kin.athena.service.vpn.network.util.NetworkConstants
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import javax.inject.Inject

class LogRule @Inject constructor(
    private val preferencesUseCases: PreferencesUseCases,
    private val externalScope: CoroutineScope
) : FirewallRule {

    // Read for every packet on the tunnel thread
    @Volatile
    private var isLogEnabled = false
    // Slow reverse lookups must not take all the IO threads
    private val dispatcher = Dispatchers.IO.limitedParallelism(4)
    // Empty: no name
    private val hostnames = LruCache<String, String>(256)

    init {
        updateLogStatus()
    }

    fun updateLogStatus(enabled: Boolean? = null) {
        if (enabled != null) {
            isLogEnabled = enabled
            Logger.debug { "[Rules] Packet logging enabled=$enabled" }
        } else {
            externalScope.launch(Dispatchers.IO) {
                preferencesUseCases.loadSettings.execute().fold(
                    ifSuccess = { settings ->
                        isLogEnabled = settings.logs
                        Logger.debug { "[Rules] Packet logging enabled=${settings.logs} (settings)" }
                    },
                    ifFailure = { error ->
                        Logger.error("Failed to load settings: ${error.message}")
                    }
                )
            }
        }
    }

    override fun check(
        packet: FireWallModel,
        dnsModel: DNSModel?,
        logUseCases: LogUseCases,
        result: FirewallResult
    ): FirewallResult {
        if (!isLogEnabled || !packet.shouldLog) return FirewallResult.ACCEPT

        val time = System.currentTimeMillis()
        externalScope.launch(dispatcher) {
            val log = Log(
                time = time,
                packageID = packet.uid,
                destinationIP = packet.destinationIP,
                destinationPort = packet.destinationPort.toString(),
                packetStatus = result,
                sourceIP = packet.sourceIP,
                sourcePort = packet.sourcePort.toString(),
                protocol = when (packet.protocol) {
                    NetworkConstants.TCP_PROTOCOL -> "TCP"
                    NetworkConstants.UDP_PROTOCOL -> "UDP"
                    NetworkConstants.ICMP_PROTOCOL -> "ICMP"
                    else -> "UKW"
                },
                destinationAddress = dnsModel?.domainName ?: hostname(packet.destinationIP)
            )
            try {
                logUseCases.addLog.execute(log)
            } catch (e: Exception) {
                Logger.error("Failed to add log: ${e.message}")
            }
        }
        return FirewallResult.ACCEPT
    }

    private fun hostname(ip: String): String? {
        val known = hostnames.get(ip) ?: ip.resolveIpToHostnameBlocking().orEmpty().also { hostnames.put(ip, it) }
        return known.ifEmpty { null }
    }
}