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

package com.kin.athena.service.root

import com.kin.athena.core.utils.constants.AppConstants

enum class Column { WIFI, DATA, BOTH, EXEMPT }

class RootInput(
    val wifi: List<Int>,
    val data: List<Int>,
    val users: List<Int>,
    val ownUid: Int,
    val ips: List<String>,
    val blockPort80: Boolean,
    val logs: Boolean,
    val interfaces: Map<String, Column>
)

// One table of iptables-save
class Table(text: String) {
    val lines = text.lines().map { it.trim() }.filter { it.isNotEmpty() }
    val valid = lines.any { it.startsWith("*") }
    val chains = lines.filter { it.startsWith(":") }.map { it.substring(1).substringBefore(' ') }.toSet()
    val output = lines.filter { it.startsWith("-A OUTPUT ") }

    fun rules(chain: String) = lines.filter { it.startsWith("-A $chain ") }
}

object RootRules {
    const val MAIN = "EasyApps"
    const val IPS = "EasyApps-ips"
    const val WIFI = "EasyApps-wifi"
    const val DATA = "EasyApps-data"
    const val BOTH = "EasyApps-both"
    const val REJECT = "EasyApps-reject"
    val CHAINS = listOf(MAIN, IPS, WIFI, DATA, BOTH, REJECT)
    // Root mode's DNS filter (RootDnsFilter), in the raw table: before conntrack and every filter rule
    const val DNS = "EasyApps-dns"
    private const val DNS_HOOK = "-A OUTPUT -j $DNS"

    private const val HOOK = "-A OUTPUT -j $MAIN"
    private const val NFLOG = "-j NFLOG --nflog-group ${AppConstants.NetworkConstants.NFLOG_GROUP_ID}"
    // Left in OUTPUT by older versions
    private const val LEGACY_NFLOG = "-A OUTPUT $NFLOG"
    // The port-53 redirect of versions up to 1.80, to the DNS server set then. DNS changers (Magisk modules, scripts)
    // add the same shape, so only the destinations in oldDns() count, and only until root mode first ran in this version
    private val LEGACY_DNAT = Regex("^-A OUTPUT -p (udp|tcp) -m (udp|tcp) --dport 53 -j DNAT --to-destination (\\S+:53)$")

    private val NAME = Regex("^[A-Za-z0-9_.:-]{1,15}$")
    private val IP = Regex("^[0-9A-Fa-f.:]+(/[0-9]{1,3})?$")

    // For interfaces without a network callback; anything else counts as both
    private val PREFIXES = listOf(
        "wlan+" to Column.WIFI, "v4-wlan+" to Column.WIFI, "swlan+" to Column.WIFI,
        "eth+" to Column.WIFI, "v4-eth+" to Column.WIFI,
        "rmnet+" to Column.DATA, "v4-rmnet+" to Column.DATA, "r_rmnet+" to Column.DATA,
        "ccmni+" to Column.DATA, "v4-ccmni+" to Column.DATA, "cc2mni+" to Column.DATA, "cc3mni+" to Column.DATA,
        "wwan+" to Column.DATA, "v4-wwan+" to Column.DATA,
        "seth_lte+" to Column.DATA, "v4-seth_lte+" to Column.DATA, "sipa_eth+" to Column.DATA
    )

    fun isName(name: String) = NAME.matches(name)

    fun isV6(ip: String) = ip.contains(':')

    fun isIp(ip: String) = IP.matches(ip)

    /** The DNAT destinations, as iptables-save prints them, that 1.80 used for [dns4] and [dns6]. */
    fun oldDns(dns4: String, dns6: String): Set<String> {
        val out = HashSet<String>()
        if (isIp(dns4) && !isV6(dns4) && '/' !in dns4) out += "$dns4:53"
        if (isIp(dns6) && isV6(dns6) && '/' !in dns6) {
            // A literal: no lookup; iptables-save prints the compressed lowercase form
            val v6 = try { java.net.InetAddress.getByName(dns6).hostAddress?.substringBefore('%')?.lowercase() } catch (e: Exception) { null }
            if (v6 != null) out += "[$v6]:53"
        }
        return out
    }

    // The rules of Athena's chains, in the form iptables-save prints them
    fun rules(input: RootInput, v6: Boolean): List<String> {
        val lines = ArrayList<String>()
        lines += "-A $MAIN -o lo -j RETURN"
        if (input.logs) lines += "-A $MAIN $NFLOG"
        lines += "-A $MAIN -j $IPS"
        // The resolver's DNS (root and the DNS uid), never blocked
        for (uid in listOf(0, 1051)) {
            lines += "-A $MAIN -p udp -m udp --dport 53 -m owner --uid-owner $uid -j RETURN"
            lines += "-A $MAIN -p tcp -m tcp --dport 53 -m owner --uid-owner $uid -j RETURN"
            lines += "-A $MAIN -p tcp -m tcp --dport 853 -m owner --uid-owner $uid -j RETURN"
        }
        input.users.forEach { lines += "-A $MAIN -m owner --uid-owner ${it * 100000}-${it * 100000 + 9999} -j RETURN" }
        lines += "-A $MAIN -m owner --uid-owner ${input.ownUid} -j RETURN"
        lines += "-A $MAIN -p esp -j RETURN"
        // Neighbour discovery and MLD
        if (v6) listOf(133, 135, 136, 143).forEach { lines += "-A $MAIN -p ipv6-icmp -m icmp6 --icmpv6-type $it -j RETURN" }
        if (input.blockPort80) lines += "-A $MAIN -p tcp -m tcp --dport 80 -j $REJECT"
        // A goto: the interface's column decides alone, the rules below are not reached after it
        input.interfaces.forEach { (name, column) -> lines += "-A $MAIN -o $name ${target(column)}" }
        PREFIXES.forEach { (name, column) -> lines += "-A $MAIN -o $name ${target(column)}" }
        lines += "-A $MAIN -g $BOTH"
        lines += "-A $BOTH -j $WIFI"
        lines += "-A $BOTH -j $DATA"
        input.ips.filter { isV6(it) == v6 }.forEach { lines += "-A $IPS -d ${if ('/' in it) it else it + if (v6) "/128" else "/32"} -j $REJECT" }
        input.wifi.forEach { lines += "-A $WIFI -m owner --uid-owner $it -j $REJECT" }
        input.data.forEach { lines += "-A $DATA -m owner --uid-owner $it -j $REJECT" }
        lines += "-A $REJECT -j REJECT --reject-with ${if (v6) "icmp6-adm-prohibited" else "icmp-port-unreachable"}"
        return lines
    }

    private fun target(column: Column) = when (column) {
        Column.WIFI -> "-g $WIFI"
        Column.DATA -> "-g $DATA"
        Column.BOTH -> "-g $BOTH"
        Column.EXEMPT -> "-j RETURN"
    }

    // The chains are flushed and filled again in one table replace: no gap, and the same result every time
    fun apply(rules: List<String>, filter: Table, nat: Table, oldDns: Set<String> = emptySet()): String {
        val lines = arrayListOf("*filter")
        CHAINS.forEach { lines += ":$it - [0:0]" }
        lines += legacy(filter)
        if (!hooked(filter)) {
            repeat(filter.output.count { it == HOOK }) { lines += "-D OUTPUT -j $MAIN" }
            lines += "-I OUTPUT 1 -j $MAIN"
        }
        lines += rules
        lines += "COMMIT"
        lines += natRemoval(nat, oldDns)
        return lines.joinToString("\n", postfix = "\n")
    }

    // Only Athena's own chains and rules, also those of older versions
    fun removal(filter: Table, nat: Table, oldDns: Set<String> = emptySet()): String? {
        val own = filter.chains.filter { it.startsWith(MAIN) }
        val lines = arrayListOf("*filter")
        repeat(filter.output.count { it == HOOK }) { lines += "-D OUTPUT -j $MAIN" }
        lines += legacy(filter)
        // Older versions jumped to these chains from OUTPUT too
        filter.output.filter { line -> own.any { line == "-A OUTPUT -j $it" } && line != HOOK }.forEach { lines += "-D" + it.removePrefix("-A") }
        own.forEach { lines += "-F $it" }
        own.forEach { lines += "-X $it" }
        lines += "COMMIT"
        lines += natRemoval(nat, oldDns)
        return if (lines.size == 2) null else lines.joinToString("\n", postfix = "\n")
    }

    private fun legacy(filter: Table) = filter.output.filter { it == LEGACY_NFLOG }.map { "-D" + it.removePrefix("-A") }

    private fun natRemoval(nat: Table, oldDns: Set<String>): List<String> {
        val dnat = oldDnat(nat, oldDns)
        if (dnat.isEmpty()) return emptyList()
        return listOf("*nat") + dnat.map { "-D" + it.removePrefix("-A") } + "COMMIT"
    }

    private fun hooked(filter: Table) = filter.output.firstOrNull() == HOOK && filter.output.count { it == HOOK } == 1

    fun matches(rules: List<String>, filter: Table, nat: Table, oldDns: Set<String> = emptySet()): Boolean {
        if (!hooked(filter) || hasLegacy(filter, nat, oldDns)) return false
        if (!CHAINS.all { it in filter.chains }) return false
        return CHAINS.all { chain ->
            val prefix = "-A $chain "
            filter.rules(chain).map { key(it) }.sorted() == rules.filter { it.startsWith(prefix) }.map { key(it) }.sorted()
        }
    }

    fun hasRules(filter: Table) = filter.output.any { it == HOOK }

    fun clean(filter: Table, nat: Table, oldDns: Set<String> = emptySet()) =
        filter.chains.none { it.startsWith(MAIN) } && !hasRules(filter) && !hasLegacy(filter, nat, oldDns)

    private fun hasLegacy(filter: Table, nat: Table, oldDns: Set<String>) =
        filter.output.any { it == LEGACY_NFLOG } || oldDnat(nat, oldDns).isNotEmpty()

    private fun oldDnat(nat: Table, oldDns: Set<String>) =
        if (oldDns.isEmpty()) emptyList() else nat.output.filter { LEGACY_DNAT.find(it)?.groupValues?.get(3)?.lowercase() in oldDns }

    // Android's own OUTPUT jump that an older version's table flush removed (only a reboot brings it back)
    fun netdHookMissing(filter: Table) = "bw_OUTPUT" in filter.chains && filter.output.none { it == "-A OUTPUT -j bw_OUTPUT" }

    // The device's own DNS queries go to the DNS filter's queue; with no program on it the kernel lets them through.
    // Tethering's DNS (dns_tether, 1052) asks for the hotspot's clients, which stay unfiltered
    fun dnsRules(queue: Int) = listOf(
        "-A $DNS -m owner --uid-owner 1052 -j RETURN",
        "-A $DNS -p udp -m udp --dport 53 -j NFQUEUE --queue-num $queue --queue-bypass"
    )

    fun dnsApply(rules: List<String>, raw: Table): String {
        val lines = arrayListOf("*raw", ":$DNS - [0:0]")
        if (!dnsHooked(raw)) {
            repeat(raw.output.count { it == DNS_HOOK }) { lines += "-D OUTPUT -j $DNS" }
            lines += "-I OUTPUT 1 -j $DNS"
        }
        lines += rules
        lines += "COMMIT"
        return lines.joinToString("\n", postfix = "\n")
    }

    fun dnsMatches(rules: List<String>, raw: Table) =
        dnsHooked(raw) && DNS in raw.chains && raw.rules(DNS).map { dnsKey(it) } == rules.map { dnsKey(it) }

    // Also what an earlier process left
    fun dnsRemoval(raw: Table): String? {
        if (dnsClean(raw)) return null
        val lines = arrayListOf("*raw")
        repeat(raw.output.count { it == DNS_HOOK }) { lines += "-D OUTPUT -j $DNS" }
        if (DNS in raw.chains) {
            lines += "-F $DNS"
            lines += "-X $DNS"
        }
        lines += "COMMIT"
        return lines.joinToString("\n", postfix = "\n")
    }

    fun dnsClean(raw: Table) = DNS !in raw.chains && raw.output.none { it == DNS_HOOK }

    private fun dnsHooked(raw: Table) = raw.output.count { it == DNS_HOOK } == 1

    private fun dnsKey(line: String): String {
        val tokens = line.split(Regex("\\s+"))
        fun after(option: String) = tokens.indexOf(option).takeIf { it >= 0 }?.let { tokens.getOrNull(it + 1) }
        return listOf(after("--uid-owner"), after("-p"), after("--dport"), after("-j"), after("--queue-num"), "--queue-bypass" in tokens)
            .joinToString("|")
    }

    // The parts of a rule that matter, so iptables versions that order or spell options differently still compare equal
    private fun key(line: String): String {
        val tokens = line.split(Regex("\\s+"))
        fun after(option: String) = tokens.indexOf(option).takeIf { it >= 0 }?.let { tokens.getOrNull(it + 1) }
        val proto = when (val p = after("-p")) {
            "ipv6-icmp", "icmpv6", "58" -> "icmp6"
            else -> p
        }
        return listOf(tokens.getOrNull(1), after("-o"), after("--uid-owner"), proto, after("--dport"), after("--icmpv6-type"),
            "-d" in tokens, after("-j") ?: "g:" + after("-g")).joinToString("|")
    }
}
