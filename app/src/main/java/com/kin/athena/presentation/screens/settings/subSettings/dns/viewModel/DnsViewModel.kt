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
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import com.kin.athena.core.utils.extensions.hasNetwork
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.kin.athena.core.logging.Logger
import com.kin.athena.data.cache.DomainCacheService
import com.kin.athena.domain.model.HostsStatus
import com.kin.athena.presentation.screens.settings.subSettings.dns.components.DownloadState
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabase
import com.kin.athena.presentation.screens.settings.subSettings.dns.root.HostsManager
import com.kin.athena.service.root.dns.RootDnsFilter
import com.kin.athena.service.shizuku.PrivateDnsController
import com.kin.athena.service.shizuku.PrivateDnsState
import com.kin.athena.service.utils.manager.FirewallManager
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.withTimeoutOrNull
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.inject.Inject

@HiltViewModel
class BlockListViewModel @Inject constructor(
    val ruleDatabase: RuleDatabase,
    val firewallManager: FirewallManager,
    private val domainCacheService: DomainCacheService,
    hostsManager: HostsManager,
    rootDnsFilter: RootDnsFilter,
    private val privateDnsController: PrivateDnsController,
    @ApplicationContext private val context: Context
) : ViewModel() {
    // Root mode's hosts file, and whether its DNS filter blocks the subdomains too
    val hostsStatus: StateFlow<HostsStatus> = combine(hostsManager.status, rootDnsFilter.active) { status, filtering ->
        if (status is HostsStatus.Applied) status.copy(subdomains = filtering) else status
    }.stateIn(viewModelScope, SharingStarted.Eagerly, hostsManager.status.value)

    // Shizuku mode's Private DNS
    val privateDns: StateFlow<PrivateDnsState> = privateDnsController.state

    /** After the hostname or the switches of Shizuku mode were saved */
    fun onPrivateDnsChanged() = privateDnsController.onFilterChanged()

    fun replaceOwnPrivateDns() = privateDnsController.replaceOwn()
    
    private val _downloadState = MutableStateFlow<DownloadState?>(null)
    val downloadState: StateFlow<DownloadState?> = _downloadState
    
    private val _showDownloadDialog = MutableStateFlow(false)
    val showDownloadDialog: StateFlow<Boolean> = _showDownloadDialog
    
    private val _currentDownloadingRule = MutableStateFlow<String?>(null)
    val currentDownloadingRule: StateFlow<String?> = _currentDownloadingRule

    private val _downloadProgress = MutableStateFlow(0)
    val downloadProgress: StateFlow<Int> = _downloadProgress

    private val _downloadStage = MutableStateFlow("")
    val downloadStage: StateFlow<String> = _downloadStage

    val isLoading = domainCacheService.isLoading
    val isInitialized = domainCacheService.isInitialized

    init {
        // Domain initialization happens automatically in App.onCreate()
        // No need to call it here - it would block the UI
    }

    fun refreshDomains() {
        Logger.debug { "[UI] Domain cache refresh requested" }
        domainCacheService.forceRefresh()
    }
    
    fun invalidateDomainsCache() {
        Logger.debug { "[UI] Domain cache invalidated" }
        domainCacheService.invalidateCache()
    }
    
    fun startDownload(ruleName: String) {
        Logger.debug { "[Blocklist] Download started rule=$ruleName" }
        _currentDownloadingRule.value = ruleName
        _downloadProgress.value = 0
        _downloadStage.value = ""
        _downloadState.value = DownloadState.Downloading
        _showDownloadDialog.value = true
    }
    
    fun downloadSuccess() {
        Logger.debug { "[Blocklist] Download finished rule=${_currentDownloadingRule.value}" }
        _downloadState.value = DownloadState.Success
    }
    
    fun downloadNetworkError() {
        Logger.debug { "[Blocklist] Download network error rule=${_currentDownloadingRule.value}" }
        _downloadState.value = DownloadState.NetworkError
    }
    
    fun downloadError() {
        Logger.debug { "[Blocklist] Download failed rule=${_currentDownloadingRule.value}" }
        _downloadState.value = DownloadState.Error
    }

    fun updateProgress(progress: Int, stage: String) {
        _downloadProgress.value = progress
        _downloadStage.value = stage
    }

    fun dismissDownloadDialog() {
        _showDownloadDialog.value = false
        _downloadState.value = null
        _currentDownloadingRule.value = null
        _downloadProgress.value = 0
        _downloadStage.value = ""
    }
    
    fun hasNetwork(): Boolean = context.hasNetwork()

    /**
     * Whether the server of [url] can be reached. Android's own check answers at once; where it found no internet (a Wi-Fi
     * without it, a sign-in page, or a network that blocks the check) the server itself is tried for [PROBE_MILLIS].
     */
    suspend fun canReach(url: String): Boolean {
        if (!hasNetwork()) return false
        if (isNetworkAvailable()) return true
        val host = Uri.parse(url).host ?: return true
        // On its own: looking up a name can't be interrupted
        val probe = viewModelScope.async(Dispatchers.IO) {
            runCatching { Socket().use { it.connect(InetSocketAddress(host, 443), PROBE_MILLIS.toInt()) } }.isSuccess
        }
        return withTimeoutOrNull(PROBE_MILLIS) { probe.await() } ?: false
    }

    fun isNetworkAvailable(): Boolean {
        val connectivityManager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = connectivityManager.activeNetwork ?: return false
        val capabilities = connectivityManager.getNetworkCapabilities(network) ?: return false
        return capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && 
               capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }
    
    fun isNetworkError(exception: Exception): Boolean {
        return when (exception) {
            is UnknownHostException,
            is ConnectException,
            is SocketTimeoutException -> true
            is java.net.SocketException -> true
            is javax.net.ssl.SSLException -> true
            is java.io.IOException -> {
                val message = exception.message?.lowercase() ?: ""
                message.contains("network") || 
                message.contains("connection") || 
                message.contains("timeout") ||
                message.contains("host") ||
                message.contains("unreachable") ||
                message.contains("failed to connect")
            }
            else -> {
                val message = exception.message?.lowercase() ?: ""
                message.contains("network") || 
                message.contains("connection") || 
                message.contains("timeout") ||
                message.contains("host") ||
                message.contains("unreachable")
            }
        }
    }

    private companion object {
        const val PROBE_MILLIS = 3000L
    }
}
