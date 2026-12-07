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

import com.kin.athena.core.logging.Logger
import com.kin.athena.domain.model.CustomDomain
import com.kin.athena.domain.repository.CustomDomainRepository
import com.kin.athena.domain.usecase.log.LogUseCases
import com.kin.athena.service.firewall.model.FireWallModel
import com.kin.athena.service.firewall.model.FirewallResult
import com.kin.athena.service.vpn.network.transport.dns.DNSModel
import com.kin.athena.service.firewall.handler.RuleHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * The user's own allowlist and blocklist from Domain Management. Both follow their Room flows, so an entry added,
 * removed or switched while the firewall runs is checked from the next DNS query on.
 */
class CustomDomainRule @Inject constructor(
    private val customDomainRepository: CustomDomainRepository
) : FirewallRule {
    
    // Written by the flow collectors, read on the tunnel thread: each list is swapped in whole
    @Volatile
    private var allowlist = DomainSet(emptyList())
    @Volatile
    private var blocklist = DomainSet(emptyList())
    private var isCustomDomainRulesEnabled = true
    private var ruleHandler: RuleHandler? = null

    init {
        observeCustomDomains()
    }

    private fun observeCustomDomains() {
        CoroutineScope(Dispatchers.IO).launch {
            // Observe allowlist domains
            customDomainRepository.getEnabledAllowlistDomains().collect { domains ->
                allowlist = DomainSet(domains)
                Logger.debug { "[Rules] Custom allowlist loaded: ${domains.size} entries" }
            }
        }
        
        CoroutineScope(Dispatchers.IO).launch {
            // Observe blocklist domains
            customDomainRepository.getEnabledBlocklistDomains().collect { domains ->
                blocklist = DomainSet(domains)
                Logger.debug { "[Rules] Custom blocklist loaded: ${domains.size} entries" }
            }
        }
    }

    fun enableCustomDomainRules() {
        isCustomDomainRulesEnabled = true
        Logger.info("Custom domain rules enabled")
    }
    
    fun disableCustomDomainRules() {
        isCustomDomainRulesEnabled = false
        Logger.info("Custom domain rules disabled")
    }
    
    fun isCustomDomainRulesEnabled(): Boolean {
        return isCustomDomainRulesEnabled
    }
    
    fun setRuleHandler(handler: RuleHandler) {
        ruleHandler = handler
    }

    override fun check(
        packet: FireWallModel,
        dnsModel: DNSModel?,
        logUseCases: LogUseCases,
        result: FirewallResult
    ): FirewallResult {
        // If custom domain rules are disabled, don't affect the result
        if (!isCustomDomainRulesEnabled) {
            return result
        }
        
        dnsModel?.let { dns ->
            val domainName = dns.domainName.lowercase()
            
            // Check allowlist first - an allowlist entry overrides the blocklist, so www.x.com can stay open under x.com
            if (allowlist.matches(domainName)) {
                return FirewallResult.ACCEPT
            }

            // Check blocklist - if domain matches blocklist, block it
            if (blocklist.matches(domainName)) {
                return FirewallResult.DNS_BLOCKED
            }
        }
        
        // No custom domain rules matched, return the current result unchanged
        return result
    }

    /**
     * True when an enabled allowlist entry covers [domainName]. RuleHandler then skips the DNS blocklists for the
     * query, so the allowlist overrides them too. Called on the tunnel thread.
     */
    fun isAllowlisted(domainName: String): Boolean {
        return isCustomDomainRulesEnabled && allowlist.matches(domainName.lowercase())
    }
    
    /** True when an enabled blocklist entry covers [domainName] and no allowlist entry does, as [check] decides. */
    fun isBlocklisted(domainName: String): Boolean {
        if (!isCustomDomainRulesEnabled) return false
        val name = domainName.lowercase()
        return !allowlist.matches(name) && blocklist.matches(name)
    }

    /** The enabled entries of one list, built once per change of the list and only read afterwards. */
    class DomainSet(entries: List<CustomDomain>) {
        private val names: Set<String> = entries.filter { !it.isRegex }.mapTo(HashSet()) { it.domain.lowercase() }
        private val patterns: List<Regex> = entries.filter { it.isRegex }.mapNotNull { entry ->
            try {
                Regex(entry.domain, RegexOption.IGNORE_CASE)
            } catch (e: Exception) {
                Logger.error("Invalid regex pattern in custom domain: ${entry.domain}", e)
                null
            }
        }

        /** True when [domainName] (lowercase) is an entry or a subdomain of one, or matches a pattern. */
        fun matches(domainName: String): Boolean {
            if (names.isNotEmpty()) {
                var suffix = domainName
                while (true) {
                    if (suffix in names) return true
                    val dot = suffix.indexOf('.')
                    if (dot < 0) break
                    suffix = suffix.substring(dot + 1)
                }
            }
            return patterns.any { it.matches(domainName) }
        }
    }
}