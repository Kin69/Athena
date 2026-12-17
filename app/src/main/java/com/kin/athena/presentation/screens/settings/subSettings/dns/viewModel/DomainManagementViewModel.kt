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

package com.kin.athena.presentation.screens.settings.subSettings.dns.viewModel

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.domain.model.CustomDomain
import com.kin.athena.di.firewall.RulesModule
import com.kin.athena.domain.repository.CustomDomainRepository
import com.kin.athena.service.utils.manager.FirewallManager
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.launch
import java.net.IDN
import javax.inject.Inject

@HiltViewModel
class DomainManagementViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    private val customDomainRepository: CustomDomainRepository,
    private val firewallManager: FirewallManager,
    @RulesModule.ApplicationScope private val externalScope: CoroutineScope
) : ViewModel() {

    private val _allowlistDomains = MutableStateFlow<List<CustomDomain>>(emptyList())
    val allowlistDomains: StateFlow<List<CustomDomain>> = _allowlistDomains.asStateFlow()

    private val _blocklistDomains = MutableStateFlow<List<CustomDomain>>(emptyList())
    val blocklistDomains: StateFlow<List<CustomDomain>> = _blocklistDomains.asStateFlow()

    private val _isLoading = MutableStateFlow(false)
    val isLoading: StateFlow<Boolean> = _isLoading.asStateFlow()

    private val _errorMessage = MutableStateFlow<String?>(null)
    val errorMessage: StateFlow<String?> = _errorMessage.asStateFlow()

    private val _allowlistCount = MutableStateFlow(0)
    val allowlistCount: StateFlow<Int> = _allowlistCount.asStateFlow()

    private val _blocklistCount = MutableStateFlow(0)
    val blocklistCount: StateFlow<Int> = _blocklistCount.asStateFlow()

    init {
        loadDomains()
        loadCounts()
    }

    private fun loadDomains() {
        _isLoading.value = true
        
        // Load allowlist domains
        viewModelScope.launch {
            customDomainRepository.getAllowlistDomains()
                .catch { e ->
                    Logger.error("Failed to load allowlist domains: ${e.message}", e)
                    _errorMessage.value = context.getString(R.string.domains_error_load_allowlist)
                }
                .collect { domains ->
                    _allowlistDomains.value = domains
                    _isLoading.value = false
                }
        }

        // Load blocklist domains
        viewModelScope.launch {
            customDomainRepository.getBlocklistDomains()
                .catch { e ->
                    Logger.error("Failed to load blocklist domains: ${e.message}", e)
                    _errorMessage.value = context.getString(R.string.domains_error_load_blocklist)
                }
                .collect { domains ->
                    _blocklistDomains.value = domains
                }
        }
    }

    private fun loadCounts() {
        viewModelScope.launch {
            try {
                _allowlistCount.value = customDomainRepository.getAllowlistCount()
                _blocklistCount.value = customDomainRepository.getBlocklistCount()
            } catch (e: Exception) {
                Logger.error("Failed to load domain counts: ${e.message}", e)
            }
        }
    }

    /**
     * Regex mode is picked from the input itself. A pasted URL is never a regex, even when its query has "?".
     */
    fun isRegexPattern(input: String): Boolean {
        val text = input.trim()
        if (URL_LIKE.containsMatchIn(text)) {
            return false
        }
        return REGEX_MARKERS.any { text.contains(it) }
    }

    /** Validates and saves the entry. [onAdded] runs only when it was saved, otherwise [errorMessage] says why. */
    fun addDomain(input: String, description: String, isAllowlist: Boolean, onAdded: () -> Unit) {
        viewModelScope.launch {
            try {
                val isRegex = isRegexPattern(input)
                val domain = if (isRegex) input.trim() else normalizeDomain(input)
                val validationResult = validateDomain(domain, isRegex)
                Logger.debug {
                    "[UI] Add custom domain input=$input domain=$domain regex=$isRegex allowlist=$isAllowlist " +
                        "result=${(validationResult as? ValidationResult.Error)?.message ?: "valid"}"
                }
                if (validationResult is ValidationResult.Error) {
                    _errorMessage.value = validationResult.message
                    return@launch
                }

                if (customDomainRepository.isDomainExists(domain, isAllowlist)) {
                    Logger.debug { "[UI] Custom domain $domain already in ${if (isAllowlist) "allowlist" else "blocklist"}, not added" }
                    _errorMessage.value = context.getString(
                        if (isAllowlist) R.string.dns_domain_error_in_allowlist else R.string.dns_domain_error_in_blocklist
                    )
                    return@launch
                }

                val customDomain = CustomDomain(
                    domain = domain,
                    description = description,
                    isRegex = isRegex,
                    isAllowlist = isAllowlist
                )

                customDomainRepository.insertDomain(customDomain)
                updateHosts()
                loadCounts() // Update counts after adding
                _errorMessage.value = null
                Logger.debug { "[UI] Added custom domain $domain to ${if (isAllowlist) "allowlist" else "blocklist"}" }
                onAdded()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error(context.getString(R.string.domains_error_add, e.message ?: ""), e)
                _errorMessage.value = context.getString(R.string.domains_error_add, e.message ?: "")
            }
        }
    }

    fun removeDomain(domain: CustomDomain) {
        viewModelScope.launch {
            try {
                customDomainRepository.deleteDomain(domain)
                updateHosts()
                loadCounts() // Update counts after removing
                Logger.info("Removed domain: ${domain.domain} from ${if (domain.isAllowlist) "allowlist" else "blocklist"}")
                
            } catch (e: Exception) {
                Logger.error(context.getString(R.string.domains_error_remove, e.message ?: ""), e)
                _errorMessage.value = context.getString(R.string.domains_error_remove, e.message ?: "")
            }
        }
    }

    fun toggleDomainEnabled(domain: CustomDomain) {
        viewModelScope.launch {
            try {
                customDomainRepository.updateDomainEnabled(domain.id, !domain.isEnabled)
                updateHosts()
                Logger.debug { "[UI] Custom domain ${domain.domain} id=${domain.id} enabled=${domain.isEnabled}->${!domain.isEnabled}" }
                Logger.info("Toggled domain enabled state: ${domain.domain}")
                
            } catch (e: Exception) {
                Logger.error("Failed to toggle domain enabled state: ${e.message}", e)
                _errorMessage.value = context.getString(R.string.domains_error_update, e.message ?: "")
            }
        }
    }

    // Root mode writes these lists into its hosts file. Not tied to this screen, so leaving it doesn't stop the write
    private fun updateHosts() {
        externalScope.launch { firewallManager.updateDomains() }
    }

    fun clearError() {
        _errorMessage.value = null
    }

    fun validateDomain(domain: String, isRegex: Boolean): ValidationResult {
        return when {
            domain.isBlank() -> ValidationResult.Error(context.getString(R.string.dns_domain_error_empty))
            isRegex -> {
                try {
                    Regex(domain)
                    ValidationResult.Success
                } catch (e: Exception) {
                    ValidationResult.Error(context.getString(R.string.dns_domain_error_regex))
                }
            }
            // A name without a dot ("tiktok") never matches a real query, which always has a domain and a TLD
            !domain.contains('.') -> ValidationResult.Error(context.getString(R.string.dns_domain_error_no_dot))
            domain.length > 253 -> ValidationResult.Error(context.getString(R.string.dns_domain_error_too_long))
            !domain.split('.').all { isValidLabel(it) } -> ValidationResult.Error(context.getString(R.string.dns_domain_error_invalid))
            else -> ValidationResult.Success
        }
    }

    private fun isValidLabel(label: String): Boolean {
        return label.isNotEmpty() && label.length <= 63 &&
            !label.startsWith('-') && !label.endsWith('-') &&
            label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }
    }

    /**
     * Reduces what a user types or pastes to the domain a DNS query carries: "https://www.TikTok.com:443/@x?lang=en"
     * and "*.tiktok.com" both become "tiktok.com". A custom domain already covers all of its subdomains.
     */
    private fun normalizeDomain(input: String): String {
        var domain = input.trim().lowercase()

        // Remove protocol if present (http://, https://, ftp://, etc.)
        domain = domain.replace(SCHEME, "")

        // Keep only the host: no path, query, fragment, user info or port
        domain = domain.substringBefore('/').substringBefore('?').substringBefore('#')
        domain = domain.substringAfterLast('@').substringBefore(':')
        domain = domain.trimEnd('.')

        // "*.example.com" and ".example.com" mean the domain and its subdomains, which is what an entry does anyway
        while (domain.startsWith("*.") || domain.startsWith(".")) {
            domain = domain.removePrefix("*").removePrefix(".")
        }

        // Remove www. if present
        if (domain.startsWith("www.") && domain.indexOf('.', 4) != -1) {
            domain = domain.removePrefix("www.")
        }

        // DNS queries carry internationalised names in their ASCII (punycode) form
        return try {
            IDN.toASCII(domain, IDN.ALLOW_UNASSIGNED).lowercase()
        } catch (e: IllegalArgumentException) {
            domain
        }
    }

    fun deleteAllDomainsByType(isAllowlist: Boolean) {
        viewModelScope.launch {
            try {
                customDomainRepository.deleteAllDomainsByType(isAllowlist)
                updateHosts()
                loadCounts()
                Logger.info("Deleted all ${if (isAllowlist) "allowlist" else "blocklist"} domains")
                
            } catch (e: Exception) {
                Logger.error("Failed to delete all domains: ${e.message}", e)
                _errorMessage.value = context.getString(R.string.domains_error_delete, e.message ?: "")
            }
        }
    }

    private companion object {
        val SCHEME = Regex("^[a-z][a-z0-9+.-]*://")

        // A scheme, or a host with a dot and a TLD followed by a path, query or fragment: "www.example.com/?a=b"
        val URL_LIKE = Regex("^([a-z][a-z0-9+.-]*://|[a-z0-9_*.-]+\\.[a-z0-9-]{2,63}\\.?(:[0-9]+)?[/?#])", RegexOption.IGNORE_CASE)

        val REGEX_MARKERS = listOf(".*", "?", "+", "^", "$", "{", "}", "(", ")", "|", "[", "]", "\\")
    }
}

sealed class ValidationResult {
    object Success : ValidationResult()
    data class Error(val message: String) : ValidationResult()
}