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

package com.kin.athena.presentation.screens.settings.subSettings.logs.viewModel

import android.content.Context
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.snapshotFlow
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.kin.athena.core.utils.constants.AppConstants
import com.kin.athena.core.utils.extensions.getAppNameFromPackage
import com.kin.athena.core.utils.extensions.toFormattedDateTime
import com.kin.athena.core.utils.extensions.uidToApplication
import com.kin.athena.data.cache.AppIconCache
import com.kin.athena.domain.model.Log
import com.kin.athena.domain.model.LogIdRange
import com.kin.athena.domain.model.NetworkStatsState
import com.kin.athena.domain.usecase.log.LogUseCases
import com.kin.athena.service.firewall.model.FirewallResult
import com.kin.athena.service.firewall.utils.FirewallStatus
import com.kin.athena.service.utils.manager.FirewallManager
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.IdentityHashMap
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.PerformanceMonitor
import kotlin.math.abs

@HiltViewModel
class LogsViewModel @Inject constructor(
    private val logsUseCases: LogUseCases,
    private val firewallManager: FirewallManager,
    @ApplicationContext private val context: Context,
    val iconCache: AppIconCache
) : ViewModel() {
    private val _query = mutableStateOf("")
    val query: State<String> = _query

    // Kept while the screen is hidden, so coming back loads only what changed meanwhile
    private val groups = LogGroups()
    private val syncLock = Mutex()

    // Filter results of the current query per group; a group that did not change keeps its list instance
    private var filterQuery = ""
    private var filterCache = IdentityHashMap<List<Log>, List<Log>>()

    // The database is read only while the screen is visible (and 5 s after, for rotations)
    private val groupedLogs = logsUseCases.observeLogRange.execute()
        .distinctUntilChanged()
        .conflate()
        .mapNotNull { range -> sync(range) }

    val filteredLogs: StateFlow<List<List<Log>>> = combine(groupedLogs, snapshotFlow { _query.value }) { logs, query ->
        applyFilter(logs, query)
    }
        .flowOn(Dispatchers.Default)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyList())

    private var shownStats = NetworkStatsState()

    @Volatile
    private var sessionStartTime: Long? = null
    
    // Performance optimization: Cache for statistics calculations
    private val statsCache = ConcurrentHashMap<String, NetworkStatsState>()
    private var lastLogHash: Int = 0
    
    // Performance optimization: Batch update tracking
    private var pendingUpdates = 0
    private val maxBatchSize = 50
    
    // Performance monitoring
    private var cacheHits = 0
    private var cacheMisses = 0

    // Performance optimization: Implement batched updates for multiple rapid log insertions
    @OptIn(FlowPreview::class)
    val networkStats: StateFlow<NetworkStatsState> = combine(
        filteredLogs,
        firewallManager.rulesLoaded
    ) { filteredLogs, _ ->
        // Track pending updates for batching
        pendingUpdates++

        // Calculate stats based on filtered logs, firewall status is used in calculateNetworkStats
        calculateNetworkStats(filteredLogs)
    }
        .distinctUntilChanged() // Only emit when stats actually change
        .debounce(150) // Increased debounce time for better batching of rapid updates
        // Performance optimization: Only update if we have significant changes or reached batch limit
        .filter { stats -> shouldUpdateStats(stats) }
        .onEach { stats ->
            shownStats = stats
            pendingUpdates = 0 // Reset batch counter
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), NetworkStatsState())

    init {
        observeFirewallStatus()
    }

    fun deleteLogs() {
        Logger.debug { "[UI] Delete all packet logs" }
        viewModelScope.launch {
            logsUseCases.deleteLogs.execute()
            // Reset session start time when logs are deleted
            // Only set new session time if firewall is currently active
            sessionStartTime = if (isFirewallActive()) {
                System.currentTimeMillis()
            } else {
                null
            }
            // Performance optimization: Clear cache when logs are deleted
            clearStatsCache()
        }
    }

    fun onQueryChanged(newQuery: String) {
        _query.value = newQuery
    }

    fun clearQuery() {
        _query.value = ""
    }

    private fun calculateNetworkStats(logs: List<List<Log>>): NetworkStatsState {
        return PerformanceMonitor.measureTime("calculateNetworkStats") {
            // Performance optimization: Check cache first to avoid recalculation on unchanged data
            val currentLogHash = logs.hashCode()
            val isFirewallActive = isFirewallActive()
            val cacheKey = "${currentLogHash}_${isFirewallActive}_${sessionStartTime}"
            
            // Return cached result if data hasn't changed
            if (currentLogHash == lastLogHash && statsCache.containsKey(cacheKey)) {
                cacheHits++
                PerformanceMonitor.logCacheStats("NetworkStats", cacheHits, cacheMisses)
                return@measureTime statsCache[cacheKey]!!
            }
            
            cacheMisses++
            
            // Performance optimization: Use optimized counting for large datasets
            val stats = if (logs.isEmpty()) {
                NetworkStatsState(
                    isFirewallActive = isFirewallActive,
                    sessionStartTime = sessionStartTime
                )
            } else {
                calculateStatsOptimized(logs, isFirewallActive)
            }
            
            // Cache the result
            lastLogHash = currentLogHash
            statsCache[cacheKey] = stats
            
            // Clean up old cache entries to prevent memory leaks
            if (statsCache.size > 10) {
                val oldestKey = statsCache.keys.first()
                statsCache.remove(oldestKey)
            }
            
            PerformanceMonitor.logMemoryUsage("After stats calculation")
            stats
        }
    }
    
    /**
     * Performance-optimized statistics calculation for large log datasets.
     * Uses efficient counting algorithms and avoids unnecessary iterations.
     */
    private fun calculateStatsOptimized(logs: List<List<Log>>, isFirewallActive: Boolean): NetworkStatsState {
        return PerformanceMonitor.measureTime("calculateStatsOptimized") {
            var allowedCount = 0L
            var blockedCount = 0L
            var totalCount = 0L
            
            // Single pass through all logs with optimized counting
            for (logGroup in logs) {
                val groupSize = logGroup.size
                totalCount += groupSize
                
                // Use more efficient counting for large groups
                if (groupSize > 100) {
                    // For large groups, use parallel counting if beneficial
                    val (allowed, blocked) = countPacketStatusesOptimized(logGroup)
                    allowedCount += allowed
                    blockedCount += blocked
                } else {
                    // For smaller groups, use simple iteration
                    for (log in logGroup) {
                        when (log.packetStatus) {
                            FirewallResult.ACCEPT -> allowedCount++
                            FirewallResult.DROP -> blockedCount++
                            FirewallResult.DNS_BLOCKED -> blockedCount++
                        }
                    }
                }
            }
            
            NetworkStatsState(
                allowedCount = allowedCount,
                blockedCount = blockedCount,
                totalCount = totalCount,
                isFirewallActive = isFirewallActive,
                sessionStartTime = sessionStartTime
            )
        }
    }
    
    /**
     * Optimized counting for large log groups using efficient algorithms.
     */
    private fun countPacketStatusesOptimized(logs: List<Log>): Pair<Long, Long> {
        var allowedCount = 0L
        var blockedCount = 0L
        
        // Use efficient iteration without unnecessary object creation
        val iterator = logs.iterator()
        while (iterator.hasNext()) {
            when (iterator.next().packetStatus) {
                FirewallResult.ACCEPT -> allowedCount++
                FirewallResult.DROP -> blockedCount++
                FirewallResult.DNS_BLOCKED -> blockedCount++
            }
        }
        
        return Pair(allowedCount, blockedCount)
    }

    private fun observeFirewallStatus() {
        viewModelScope.launch {
            // Track firewall status changes for session start time management
            firewallManager.rulesLoaded.collect { status ->
                updateSessionStartTime(status)
                // Clear cache when firewall status changes
                clearStatsCache()
            }
        }
    }
    
    /**
     * Determines if statistics should be updated based on batching logic.
     * Helps prevent excessive UI updates during rapid log insertions.
     */
    private fun shouldUpdateStats(newStats: NetworkStatsState): Boolean {
        val currentStats = shownStats
        
        // Always update if firewall status changed
        if (currentStats.isFirewallActive != newStats.isFirewallActive) {
            return true
        }
        
        // Update if we've reached the batch size limit
        if (pendingUpdates >= maxBatchSize) {
            return true
        }
        
        // Update if there's a significant change in counts (more than 10% or 100 items)
        val totalDiff = abs(newStats.totalCount - currentStats.totalCount)
        val significantChange = totalDiff >= 100 || 
            (currentStats.totalCount > 0 && totalDiff.toDouble() / currentStats.totalCount > 0.1)
        
        return significantChange
    }
    
    /**
     * Clears the statistics cache to ensure fresh calculations.
     * Called when firewall status changes or logs are deleted.
     */
    private fun clearStatsCache() {
        statsCache.clear()
        lastLogHash = 0
        // Reset performance counters
        cacheHits = 0
        cacheMisses = 0
    }

    private fun isFirewallActive(): Boolean {
        return when (firewallManager.rulesLoaded.value) {
            is FirewallStatus.ONLINE -> true
            is FirewallStatus.LOADING -> true
            is FirewallStatus.OFFLINE -> false
            is FirewallStatus.MAGISK_SYSTEMLESS_ERROR -> false
        }
    }

    /**
     * Updates session start time based on firewall lifecycle changes.
     * Session starts when firewall becomes active (ONLINE) and resets when it goes offline.
     */
    private fun updateSessionStartTime(status: FirewallStatus) {
        when (status) {
            is FirewallStatus.ONLINE -> {
                // Start new session when firewall comes online (if not already started)
                if (sessionStartTime == null) {
                    sessionStartTime = System.currentTimeMillis()
                }
            }
            is FirewallStatus.OFFLINE, 
            is FirewallStatus.MAGISK_SYSTEMLESS_ERROR -> {
                // Keep session time when firewall goes offline to preserve "since last session" info
                // Session time will be reset when firewall comes back online or logs are deleted
            }
            is FirewallStatus.LOADING -> {
                // Don't change session time during loading state
            }
        }
    }

    private fun applyFilter(logs: List<List<Log>>, query: String): List<List<Log>> {
        val currentQuery = query.trim()
        if (currentQuery.isEmpty()) {
            filterCache.clear()
            return logs
        }
        if (currentQuery != filterQuery) {
            filterQuery = currentQuery
            filterCache.clear()
        }
        return PerformanceMonitor.measureTime("applyFilterOptimized") {
            val lowerQuery = currentQuery.lowercase() // Convert once instead of per comparison
            val next = IdentityHashMap<List<Log>, List<Log>>()
            val filtered = logs.mapNotNull { group ->
                val filteredGroup = filterCache[group] ?: group.filter { log -> matchesQuery(log, lowerQuery) }
                next[group] = filteredGroup
                // Only return non-empty groups
                if (filteredGroup.isNotEmpty()) filteredGroup else null
            }
            filterCache = next
            filtered
        }
    }

    /**
     * Optimized query matching with early exit strategy.
     */
    private fun matchesQuery(log: Log, lowerQuery: String): Boolean {
        // Check simple string fields first (fastest)
        if (log.destinationIP.contains(lowerQuery, ignoreCase = true) ||
            log.sourceIP.contains(lowerQuery, ignoreCase = true) ||
            log.sourcePort.contains(lowerQuery, ignoreCase = true) ||
            log.destinationPort.contains(lowerQuery, ignoreCase = true) ||
            log.protocol.lowercase().contains(lowerQuery) ||
            log.packetStatus.name.lowercase().contains(lowerQuery)) {
            return true
        }
        
        // Check destination address (may be null)
        log.destinationAddress?.lowercase()?.let { address ->
            if (address.contains(lowerQuery)) return true
        }
        
        // Check app name (most expensive operation, do last)
        val application = context.uidToApplication(log.packageID)?.packageID
        val appName = application?.let { context.getAppNameFromPackage(it) }?.lowercase()
        if (appName?.contains(lowerQuery) == true) return true
        
        // Check formatted time (expensive, do last)
        val formattedTime = log.time.toFormattedDateTime().lowercase()
        return formattedTime.contains(lowerQuery)
    }

    /**
     * Brings [groups] up to [range]: forgets the entries deleted from the database and reads only the newer ones,
     * at most [AppConstants.DatabaseConstants.MAX_LOGS]. Returns the groups, or null when nothing could be read.
     */
    private suspend fun sync(range: LogIdRange): List<List<Log>>? = syncLock.withLock {
        val first = range.firstId
        val last = range.lastId
        if (first == null || last == null) {
            groups.clear()
            return@withLock groups.snapshot()
        }
        if (last < groups.lastId) groups.clear()
        val windowStart = maxOf(first, last - AppConstants.DatabaseConstants.MAX_LOGS + 1)
        var after = maxOf(groups.lastId, windowStart - 1)
        val added = ArrayList<Log>()
        while (after < last) {
            val chunk = logsUseCases.getLogsAfter.execute(after, LOAD_CHUNK).fold(
                ifSuccess = { it },
                ifFailure = { error ->
                    Logger.error("Failed to load packet logs: ${error.message}")
                    return@withLock null
                }
            )
            if (chunk.isEmpty()) break
            added.addAll(chunk)
            after = chunk.last().id
        }
        // Nothing suspends below, so a cancelled sync leaves the groups as they were
        groups.dropBefore(windowStart)
        groups.append(added)
        groups.snapshot()
    }

    private companion object {
        const val STOP_TIMEOUT_MS = 5_000L
        const val LOAD_CHUNK = 2_000
    }
}
