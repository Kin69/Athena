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

package com.kin.athena.data.cache

import com.kin.athena.core.logging.Logger
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class DomainCacheService @Inject constructor(
    private val ruleDatabase: RuleDatabase
) {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    
    private val _isLoading = MutableStateFlow(false)
    val isLoading: StateFlow<Boolean> = _isLoading
    
    private val _isInitialized = MutableStateFlow(false)
    val isInitialized: StateFlow<Boolean> = _isInitialized
    
    // Guarded by this: a load was asked for while one ran, which may have read the lists before the change or before
    // the VPN retained the rules
    private var refreshPending = false

    /** Loads the rules, or counts them when nothing checks names. Costs nothing when the lists did not change. */
    @Synchronized
    fun initializeGlobally() {
        if (_isLoading.value) {
            Logger.debug("DomainCache: Already loading, loading again after it")
            refreshPending = true
            return
        }

        _isLoading.value = true
        Logger.info("DomainCache: Starting background domain initialization")
        serviceScope.launch {
            try {
                ruleDatabase.initialize()
                _isInitialized.value = true
                Logger.info("DomainCache: Background initialization completed")
            } catch (e: Exception) {
                Logger.error("DomainCache: Failed to initialize domains", e)
            } finally {
                synchronized(this@DomainCacheService) {
                    _isLoading.value = false
                    if (refreshPending) {
                        refreshPending = false
                        Logger.debug { "[Blocklist] Loading the lists again for a request made during the last load" }
                        initializeGlobally()
                    }
                }
            }
        }
    }
    
    fun invalidateCache() {
        Logger.info("DomainCache: Cache invalidated, will reload on next access")
        _isInitialized.value = false
    }
    
    @Synchronized
    fun forceRefresh() {
        Logger.info("DomainCache: Force refresh requested")
        _isInitialized.value = false
        initializeGlobally()
    }
}