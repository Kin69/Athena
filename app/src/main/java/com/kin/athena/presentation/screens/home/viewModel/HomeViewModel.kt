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

package com.kin.athena.presentation.screens.home.viewModel

import android.content.Context
import android.graphics.drawable.Drawable
import android.os.Process
import android.os.SystemClock
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.kin.athena.core.utils.Result
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.RootAccess
import com.kin.athena.core.utils.RootShell
import com.kin.athena.core.utils.extensions.currentApplication
import com.kin.athena.core.utils.extensions.getApplicationIcon
import com.kin.athena.core.utils.extensions.refreshUpdatedApplication
import com.kin.athena.data.service.PackageScanner
import com.kin.athena.data.service.PrivateDnsMonitor
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.model.PackageChange
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.application.FilteredApplicationResult
import com.kin.athena.service.utils.receiver.AppChangeCallback
import com.kin.athena.service.utils.receiver.AppChangeReceiver
import com.kin.athena.presentation.screens.settings.subSettings.dns.root.HostsManager
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import com.kin.athena.service.firewall.utils.FirewallStatus
import com.kin.athena.service.root.RootFirewall
import com.kin.athena.service.shizuku.ShizukuFirewallController
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.manager.FirewallMode
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import javax.inject.Inject

@HiltViewModel
class HomeViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    private val applicationUseCases: ApplicationUseCases,
    private val packageScanner: PackageScanner,
    val firewallManager: FirewallManager,
    val shizukuController: ShizukuFirewallController,
    val rootFirewall: RootFirewall,
    private val hostsManager: HostsManager,
    privateDnsMonitor: PrivateDnsMonitor
) : ViewModel() {
    
    // Professional state management
    private val _applicationState = mutableStateOf<ApplicationListState>(ApplicationListState.Loading)
    val applicationState: State<ApplicationListState> = _applicationState

    // Whether the window has drawn its first frame, see HomeScreenContent
    private val _windowDrawn = mutableStateOf(false)
    val windowDrawn: State<Boolean> = _windowDrawn

    private val _searchQuery = mutableStateOf("")
    val searchQuery: State<String> = _searchQuery

    // Every read of the list, see refreshList(); a newer read replaces an older one
    private var listJob: Job? = null

    // This screen's package scan (see PackageScanner), which is also the initial load; requests while it runs become
    // one more pass
    private var scanJob: Job? = null
    private var rescanRequested = false
    private var scanRunning = false
    private var lastScanFailed = false

    // First start, while PackageScanner.fillingEmptyList: the list area stays empty until the scan has saved every row
    // the list shows, so the whole sorted list appears at once. Only if that takes longer than FILL_FALLBACK_MS after
    // initialize() and nothing covers the list are the rows saved so far shown, at most every FILL_STEP_MS.
    private var initializedAt = 0L
    private var listCovered = false
    private var fillJob: Job? = null

    // Debug builds: whether the first rows and the list after the first scan have been logged, see logShownTimes()
    private var firstRowsLogged = false
    private var fullListLogged = false

    // Rows changed from the list whose write may not be visible to a read yet, by package. Without them a read that
    // started before the write puts the old access back on screen. Main thread only, like the fields above.
    private class PendingRow(val row: Application, var settledAfterRead: Long = Long.MAX_VALUE)
    private val pendingRows = mutableMapOf<String, PendingRow>()
    private var readCount = 0L

    private var currentSettingsViewModel: SettingsViewModel? = null
    
    // Removed pagination - show all applications

    // Saved scroll position for restoration
    private val _savedScrollIndex = mutableStateOf(0)
    val savedScrollIndex: State<Int> = _savedScrollIndex

    private val _savedScrollOffset = mutableStateOf(0)
    val savedScrollOffset: State<Int> = _savedScrollOffset

    // Icon cache
    val iconMap: MutableState<Map<String, Drawable?>> = mutableStateOf(emptyMap())
    
    // Track icon loading to prevent duplicates
    private var iconLoadingJob: Job? = null
    private var lastIconLoadSize = 0
    
    // Throttle refresh calls
    private var lastRefreshTime = 0L
    private val refreshThrottleMs = 1000L // 1 second minimum between refreshes

    private val _firewallClicked = mutableStateOf(false)
    val firewallClicked: State<Boolean> get() = _firewallClicked

    val rootAccess: StateFlow<RootAccess> = RootShell.access

    // The strict Private DNS hostname that gets around the DNS blocklists in VPN mode, see PrivateDnsMonitor
    val privateDnsHostname: StateFlow<String?> =
        privateDnsMonitor.strictHostname.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)

    private val _oldHostsFile = mutableStateOf(false)
    val oldHostsFile: State<Boolean> get() = _oldHostsFile
    private var hostsChecked = false

    private val _menuStatus: MutableState<Boolean> = mutableStateOf(false)
    val menuStatus: State<Boolean> = _menuStatus

    private val _notificationPermissionRequested = mutableStateOf(false)
    val notificationPermissionRequested: State<Boolean> = _notificationPermissionRequested

    private val _rootPermissionRequested = mutableStateOf(false)
    val rootPermissionRequested: State<Boolean> = _rootPermissionRequested

    private val _vpnPermissionRequested = mutableStateOf(false)
    val vpnPermissionRequested: State<Boolean> = _vpnPermissionRequested

    private val _isInitialLoad = mutableStateOf(true)
    val isInitialLoad: State<Boolean> = _isInitialLoad

    private val _showSplashScreen = mutableStateOf(true)
    val showSplashScreen: State<Boolean> = _showSplashScreen

    private var appChangeReceiver: AppChangeReceiver? = null

    fun setOldHostsFile(value: Boolean) {
        _oldHostsFile.value = value
    }

    fun setFirewallClicked(clicked: Boolean) {
        _firewallClicked.value = clicked
    }

    fun updateMenuStatus(value: Boolean) {
        _menuStatus.value = value
    }

    fun saveScrollPosition(index: Int, offset: Int) {
        _savedScrollIndex.value = index
        _savedScrollOffset.value = offset
    }

    fun refreshVisibleApplications() {
        // Before initialize() the filters are unknown, and the first read is the scan's own
        val state = _applicationState.value
        if (currentSettingsViewModel == null || state is ApplicationListState.Loading) return
        val currentTime = System.currentTimeMillis()
        if (currentTime - lastRefreshTime < refreshThrottleMs) {
            return // Throttle rapid refresh calls
        }
        lastRefreshTime = currentTime
        // Rows written meanwhile by the firewall services or the details screen
        if (state is ApplicationListState.Error) requestPackageScan() else refreshList()
    }

    fun setWindowDrawn() {
        _windowDrawn.value = true
    }

    // Whether the list (or the text that stands for it) has been drawn once; the splash screen covers the app until then
    private val _listDrawn = mutableStateOf(false)
    val listDrawn: State<Boolean> = _listDrawn

    fun setListDrawn() {
        if (_listDrawn.value) return
        _listDrawn.value = true
        Logger.debug { "[Perf] App list drawn at ${SystemClock.uptimeMillis() - Process.getStartUptimeMillis()} ms after process start" }
    }

    fun updateSearchQuery(query: String) {
        _searchQuery.value = query
        refreshList(debounceMillis = SEARCH_DEBOUNCE_MS)
    }

    fun clearSearchQuery() {
        _searchQuery.value = ""
        refreshList()
    }

    fun updateFirewallStatus(value: FirewallStatus, serviceType: FirewallMode) {
        Logger.debug { "[UI] Firewall ${value.name()} requested mode=$serviceType current=${firewallManager.rulesLoaded.value.name()} by=${Logger.caller()}" }
        firewallManager.setFirewallMode(serviceType)
        value?.let {
            if (it.name() == FirewallStatus.ONLINE.name()) firewallManager.startFirewall() else if (it.name() == FirewallStatus.OFFLINE.name()) firewallManager.stopFirewall()
        }
    }


    fun updateNotificationPermissionStatus(isRequested: Boolean) {
        _notificationPermissionRequested.value = isRequested
    }

    fun updateRootPermissionStatus(isRequested: Boolean) {
        _rootPermissionRequested.value = isRequested
    }

    fun updateVpnPermissionStatus(isRequested: Boolean) {
        _vpnPermissionRequested.value = isRequested
    }

    /** Reads the list again with the current filters and search. A read still running is replaced. */
    private fun refreshList(debounceMillis: Long = 0) {
        listJob?.cancel()
        listJob = viewModelScope.launch {
            if (debounceMillis > 0) delay(debounceMillis)
            val read = ++readCount
            val query = _searchQuery.value
            val settings = currentSettings()
            val result = withContext(Dispatchers.IO) {
                applicationUseCases.getFilteredApplications.execute(
                    showSystemPackages = settings.showSystemPackages,
                    showOfflinePackages = settings.showOfflinePackages,
                    searchQuery = query
                )
            }.fold(
                ifSuccess = { it },
                ifFailure = {
                    Logger.error("Failed to read the app list: ${it.message}")
                    null
                }
            )
            showList(result, read)
        }
    }

    private suspend fun showList(result: FilteredApplicationResult?, read: Long) {
        val current = _applicationState.value
        if (result != null && holdsFirstFill(current)) {
            if (current !is ApplicationListState.Success) _applicationState.value = ApplicationListState.FirstScan
            return
        }
        _applicationState.value = when {
            // A failed read never hides rows that are shown
            result == null && current is ApplicationListState.Success -> current.copy(isRefreshing = scanRunning)
            result == null && scanRunning -> ApplicationListState.FirstScan
            result == null -> ApplicationListState.Error(context.getString(R.string.home_apps_load_failed))
            result.applications.isEmpty() && current !is ApplicationListState.Success && !hasStoredApplications() -> when {
                scanRunning -> ApplicationListState.FirstScan
                lastScanFailed -> ApplicationListState.Error(context.getString(R.string.home_apps_load_failed))
                else -> ApplicationListState.Success(emptyList(), 0)
            }
            else -> ApplicationListState.Success(
                withPendingRows(result.applications, read), result.totalCount,
                isRefreshing = scanRunning, isFirstFill = packageScanner.fillingEmptyList
            )
        }
        if (Logger.isDebug) logShownTimes()
    }

    /** Logs when the list first has rows and when it first has the scan's result, in ms since the process started. */
    private fun logShownTimes() {
        val state = _applicationState.value as? ApplicationListState.Success ?: return
        if (state.applications.isEmpty()) return
        val sinceStart = SystemClock.uptimeMillis() - Process.getStartUptimeMillis()
        if (!firstRowsLogged) {
            firstRowsLogged = true
            Logger.debug { "[Perf] First app rows shown rows=${state.applications.size} at $sinceStart ms after process start" }
        }
        if (!fullListLogged && !state.isRefreshing) {
            fullListLogged = true
            Logger.debug { "[Perf] Scanned app list shown rows=${state.applications.size} at $sinceStart ms after process start" }
        }
    }

    /** Whether a read during the first scan stays off screen, see [initializedAt]. */
    private fun holdsFirstFill(current: ApplicationListState): Boolean {
        if (!packageScanner.fillingEmptyList || !packageScanner.shownRowsPending) return false
        // Under the first-start help nobody sees rows arrive, so they come all at once when it closes
        if (listCovered) return true
        return current !is ApplicationListState.Success && SystemClock.uptimeMillis() - initializedAt < FILL_FALLBACK_MS
    }

    /** Whether something covers the list, such as the first-start help. Rows of the first scan wait while it does. */
    fun setListCovered(covered: Boolean) {
        if (listCovered == covered) return
        listCovered = covered
        if (!covered && packageScanner.fillingEmptyList) refreshList()
    }

    /** Whether any row is stored, whatever the filters. False also when the database cannot be read. */
    private suspend fun hasStoredApplications(): Boolean = withContext(Dispatchers.IO) {
        applicationUseCases.getFilteredApplications.execute(
            showSystemPackages = true, showOfflinePackages = true, searchQuery = "", limit = 1
        ).fold(ifSuccess = { it.totalCount > 0 }, ifFailure = { false })
    }

    private fun withPendingRows(rows: List<Application>, read: Long): List<Application> {
        // A read started after the write settled has the row from the database
        pendingRows.values.removeAll { read > it.settledAfterRead }
        if (pendingRows.isEmpty()) return rows
        val merged = rows.map { pendingRows[it.packageID]?.row ?: it }
        val pinMoved = merged.indices.any { merged[it].isPinned != rows[it].isPinned }
        return if (pinMoved) merged.sortedWith(LIST_ORDER) else merged
    }

    /** Filters and access defaults as the shared SettingsViewModel has them. update() sets them before it calls back. */
    private fun currentSettings(): Settings = currentSettingsViewModel?.settings?.value ?: Settings()

    /** Starts the package scan, or one more pass of it when it is running. The list stays on screen meanwhile. */
    private fun requestPackageScan() {
        if (scanJob?.isActive == true) {
            rescanRequested = true
            return
        }
        scanJob = viewModelScope.launch {
            scanRunning = true
            if (_applicationState.value is ApplicationListState.Loading) {
                val startedAt = SystemClock.uptimeMillis()
                refreshList()
                listJob?.join()
                Logger.debug { "[UI] Stored app list shown state=${_applicationState.value.javaClass.simpleName} in ${SystemClock.uptimeMillis() - startedAt} ms" }
            }
            do {
                rescanRequested = false
                val settings = currentSettings()
                val startedAt = SystemClock.uptimeMillis()
                // On a first start this usually joins the scan the app started before this screen
                val result = packageScanner.scan(settings, fillsEmptyList = _applicationState.value is ApplicationListState.FirstScan)
                lastScanFailed = result is Result.Failure
                result.fold(
                    ifSuccess = { added -> Logger.debug { "[Pkg] App scan done in ${SystemClock.uptimeMillis() - startedAt} ms added=$added" } },
                    ifFailure = { Logger.error("Failed to scan the installed apps: ${it.message}") }
                )
                if (!rescanRequested) scanRunning = false
                // Merges the scan into the list shown: the same Success, so the list and its scroll position stay
                refreshList()
                listJob?.join()
            } while (rescanRequested)
        }
    }

    // Removed pagination - no longer needed
    fun loadMoreApplications(settingsViewModel: SettingsViewModel) {
        // No-op - pagination removed
    }

    fun updatePackage(packageEntity: Application, updateUI: Boolean = true) {
        viewModelScope.launch {
            Logger.info("HomeViewModel: updatePackage called for ${packageEntity.packageID}, wifi=${packageEntity.internetAccess}, cellular=${packageEntity.cellularAccess}")
            val before = (_applicationState.value as? ApplicationListState.Success)
                ?.applications?.find { it.packageID == packageEntity.packageID }
            Logger.debug {
                "[UI] App rule change pkg=${packageEntity.packageID} uid=${packageEntity.uid} " +
                    "wifi=${before?.internetAccess}->${packageEntity.internetAccess} " +
                    "cell=${before?.cellularAccess}->${packageEntity.cellularAccess} " +
                    "bypassVpn=${before?.bypassVpn}->${packageEntity.bypassVpn} " +
                    "firewall=${firewallManager.rulesLoaded.value.name()}"
            }

            // Update UI state IMMEDIATELY before database update for instant feedback
            if (updateUI) {
                pendingRows[packageEntity.packageID] = PendingRow(packageEntity)
                val currentState = _applicationState.value
                if (currentState is ApplicationListState.Success) {
                    val updatedApplications = currentState.applications.map { app ->
                        if (app.packageID == packageEntity.packageID) packageEntity else app
                    }
                    _applicationState.value = currentState.copy(applications = updatedApplications)
                    Logger.info("HomeViewModel: UI state updated immediately for ${packageEntity.packageID}")
                }
            }

            // Update database on IO thread and wait for completion. Only the changed access is written: the list's
            // copy of the row can be older than what a receiver or the notification saved since.
            withContext(Dispatchers.IO) {
                applicationUseCases.updateApplicationAccess.execute(before, packageEntity).fold(
                    ifSuccess = {},
                    ifFailure = { Logger.error("Failed to update application ${packageEntity.packageID}: ${it.message}") }
                )
            }
            // Reads from now on see the write
            pendingRows[packageEntity.packageID]?.takeIf { it.row === packageEntity }?.settledAfterRead = readCount
            Logger.info("HomeViewModel: Database updated for ${packageEntity.packageID}")

            // Apps that share the uid got the same access, show them with it
            val shown = (_applicationState.value as? ApplicationListState.Success)?.applications
            if (shown?.any { it.uid == packageEntity.uid && it.packageID != packageEntity.packageID } == true) refreshList()

            if (firewallManager.rulesLoaded.value == FirewallStatus.ONLINE) {
                withContext(Dispatchers.IO) {
                    firewallManager.updateFirewallRules(packageEntity)
                }
            } else {
                Logger.debug { "[UI] Firewall not online, rules for ${packageEntity.packageID} apply on next start" }
            }
        }
    }

    fun togglePinned(packageEntity: Application) {
        viewModelScope.launch {
            val newPinnedStatus = !packageEntity.isPinned
            Logger.info("HomeViewModel: togglePinned called for ${packageEntity.packageID}, newPinnedStatus=$newPinnedStatus")

            // Update UI state IMMEDIATELY for instant feedback
            val updatedApp = packageEntity.copy(isPinned = newPinnedStatus)
            pendingRows[packageEntity.packageID] = PendingRow(updatedApp)
            val currentState = _applicationState.value
            if (currentState is ApplicationListState.Success) {
                // Update the app in the list
                val updatedApplications = currentState.applications.map { app ->
                    if (app.packageID == packageEntity.packageID) updatedApp else app
                }
                // Sort: pinned apps first
                val sortedApplications = updatedApplications.sortedWith(LIST_ORDER)
                _applicationState.value = currentState.copy(applications = sortedApplications)
                Logger.info("HomeViewModel: UI state updated immediately for ${packageEntity.packageID}")
            }

            // Update database on IO thread
            withContext(Dispatchers.IO) {
                applicationUseCases.updatePinnedStatus.execute(packageEntity.packageID, newPinnedStatus).fold(
                    ifSuccess = {},
                    ifFailure = { Logger.error("Failed to pin application ${packageEntity.packageID}: ${it.message}") }
                )
            }
            pendingRows[packageEntity.packageID]?.takeIf { it.row === updatedApp }?.settledAfterRead = readCount
            Logger.info("HomeViewModel: Database updated for ${packageEntity.packageID}")
        }
    }

    fun addPackageByName(name: String) {
        Logger.debug { "[UI] Package added pkg=$name, adding to the app list" }
        viewModelScope.launch {
            val settings = currentSettings()
            // The same new row as the firewall's receiver saves, with the access a new app gets
            val current = withContext(Dispatchers.IO) {
                context.packageManager.currentApplication(name, settings.wiFiDefault, settings.cellularDefault)
            } ?: run {
                Logger.error("Package $name not found.")
                return@launch
            }
            withContext(Dispatchers.IO) {
                applicationUseCases.handlePackageChange.execute(PackageChange.Installed(current))
            }.fold(
                ifSuccess = {},
                ifFailure = { Logger.error("Failed to add application $name: ${it.message}") }
            )
            // The row is written, no scan needed; a burst of installs becomes about one read
            refreshList(debounceMillis = PACKAGE_EVENT_DEBOUNCE_MS)
        }
    }

    fun initialize(settingsViewModel: SettingsViewModel) {
        // Store settings reference for search and filtering
        currentSettingsViewModel = settingsViewModel

        // Before the first read, so no install or uninstall falls between the read and the scan
        if (appChangeReceiver == null) {
            appChangeReceiver = AppChangeReceiver(createAppChangeCallback())
            appChangeReceiver?.register(context)
        }

        settingsViewModel.onAppFilteringSettingsChanged = {
            Logger.debug { "[UI] App filters changed, showing the stored rows, then scanning" }
            // Stored rows at once; rows for apps the new filters show that have none yet come with the scan
            refreshList()
            requestPackageScan()
        }

        if (fillJob == null) {
            initializedAt = SystemClock.uptimeMillis()
            fillJob = viewModelScope.launch {
                // First start: each batch the scan saves is read, and showList() decides whether it is shown yet
                packageScanner.rowsAdded.drop(1).collect {
                    if (!packageScanner.fillingEmptyList) return@collect
                    refreshList()
                    listJob?.join()
                    // A list still filling changes at most every FILL_STEP_MS; the batches meanwhile become one read
                    if (_applicationState.value is ApplicationListState.Success && packageScanner.fillingEmptyList) delay(FILL_STEP_MS)
                }
            }
            viewModelScope.launch {
                delay(FILL_FALLBACK_MS)
                if (packageScanner.fillingEmptyList) refreshList()
            }
        }

        // The stored list first, then the scan; a recreated activity keeps the list it has
        if (_applicationState.value !is ApplicationListState.Success) requestPackageScan()
    }

    fun loadIcons(applications: List<Application>, settingsViewModel: SettingsViewModel, color: Color) {
        // Prevent duplicate icon loading. The same size is not enough: an install plus an uninstall, or an update that
        // dropped an icon, keep the size, and rows without an icon are not drawn.
        if (applications.size == lastIconLoadSize && applications.all { iconMap.value.containsKey(it.packageID) }) {
            return // Same size, likely a duplicate call
        }
        
        // Cancel previous icon loading job
        iconLoadingJob?.cancel()
        
        iconLoadingJob = viewModelScope.launch(Dispatchers.IO) {
            val existingIcons = iconMap.value
            
            // Only load icons for new applications
            val newApps = applications.filter { !existingIcons.containsKey(it.packageID) }
            if (newApps.isEmpty()) {
                lastIconLoadSize = applications.size
                return@launch
            }
            
            // Prioritize the first 15 applications for immediate loading
            val priorityApps = newApps.take(15)
            val remainingApps = newApps.drop(15)
            
            // Load priority apps first (first 15) with no delay
            if (priorityApps.isNotEmpty()) {
                val priorityIcons = priorityApps.mapNotNull { application ->
                    try {
                        val icon = application.getApplicationIcon(
                            context.packageManager,
                            tintColor = color.toArgb(),
                            useDynamicIcon = settingsViewModel.settings.value.useDynamicIcons,
                            context
                        )
                        application.packageID to icon
                    } catch (e: Exception) {
                        Logger.error("Failed to load icon for ${application.packageID}: ${e.message}", e)
                        application.packageID to null
                    }
                }.toMap()
                
                // Update priority icons immediately
                iconMap.value = iconMap.value + priorityIcons
                Logger.info("HomeViewModel: Loaded ${priorityIcons.size} priority icons (total apps: ${applications.size})")
            }
            
            // Load remaining icons in background with delays
            if (remainingApps.isNotEmpty()) {
                remainingApps.chunked(3).forEachIndexed { index, chunk ->
                    delay(100) // Increased delay to reduce background loading frequency
                    
                    val chunkIcons = chunk.mapNotNull { application ->
                        try {
                            val icon = application.getApplicationIcon(
                                context.packageManager,
                                tintColor = color.toArgb(),
                                useDynamicIcon = settingsViewModel.settings.value.useDynamicIcons,
                                context
                            )
                            application.packageID to icon
                        } catch (e: Exception) {
                            Logger.error("Failed to load icon for ${application.packageID}: ${e.message}", e)
                            application.packageID to null
                        }
                    }.toMap()
                    
                    // Update icons incrementally
                    iconMap.value = iconMap.value + chunkIcons
                }
            }
            
            lastIconLoadSize = applications.size
        }
    }

    private fun createAppChangeCallback() = object : AppChangeCallback {
        override fun onAppInstalled(packageName: String?) {
            packageName?.let { addPackageByName(it) }
        }

        override fun onAppUninstalled(packageName: String?, dataRemoved: Boolean) {
            packageName?.let { pkg ->
                Logger.debug { "[UI] Package removed pkg=$pkg dataRemoved=$dataRemoved" }
                viewModelScope.launch {
                    withContext(Dispatchers.IO) {
                        applicationUseCases.handlePackageChange.execute(PackageChange.Removed(pkg, dataRemoved))
                    }.fold(
                        ifSuccess = {
                            // A row kept by pm uninstall -k has no icon any more and is hidden; a reinstall loads a new one
                            iconMap.value = iconMap.value - pkg
                            refreshList(debounceMillis = PACKAGE_EVENT_DEBOUNCE_MS)
                        },
                        ifFailure = { error -> Logger.error("Failed to remove application $pkg: ${error.message}") }
                    )
                }
            }
        }

        override fun onAppUpdated(packageName: String?) {
            packageName?.let {
                viewModelScope.launch {
                    withContext(Dispatchers.IO) {
                        context.packageManager.refreshUpdatedApplication(it, applicationUseCases, by = "ui")
                    }
                    // The update may bring a new icon
                    iconMap.value = iconMap.value - it
                    refreshList(debounceMillis = PACKAGE_EVENT_DEBOUNCE_MS)
                }
            }
        }
    }

    fun deleteApplication(application: Application) {
        Logger.debug { "[UI] Delete application pkg=${application.packageID}" }
        viewModelScope.launch {
            applicationUseCases.deleteApplication.execute(application)
        }
    }


    fun retryRoot() {
        // Rules that could not be applied or removed are tried again; a refused su is asked again
        if (rootFirewall.message.value != null) rootFirewall.retry() else viewModelScope.launch { RootShell.check() }
    }

    // Outside root mode: a blocklist an older version wrote into the hosts file. The file is readable without root
    fun checkOldHostsFile() {
        if (hostsChecked) return
        hostsChecked = true
        viewModelScope.launch {
            val first = withContext(Dispatchers.IO) {
                try {
                    File("/system/etc/hosts").bufferedReader().use { it.readLine() }
                } catch (e: IOException) {
                    null
                }
            }
            if (first == HostsManager.HEADER) {
                Logger.debug { "[UI] Athena's old hosts file found" }
                _oldHostsFile.value = true
            }
        }
    }

    fun restoreHosts() {
        viewModelScope.launch {
            if (RootShell.check() == RootAccess.GRANTED) {
                Logger.info("HomeViewModel: old hosts file removed: ${hostsManager.remove()}")
            }
            RootShell.close()
        }
    }
    
    override fun onCleared() {
        super.onCleared()
        // Registered on the application context: without this it outlives the ViewModel and every new one adds another
        appChangeReceiver?.unregister(context)
        appChangeReceiver = null
    }

    private companion object {
        const val SEARCH_DEBOUNCE_MS = 300L
        const val PACKAGE_EVENT_DEBOUNCE_MS = 250L

        // About 600 ms after the splash screen, which waits up to 1 s for the first rows
        const val FILL_FALLBACK_MS = 1600L
        const val FILL_STEP_MS = 300L

        // The DAO's ORDER BY is_pinned DESC, display_name COLLATE NOCASE
        val LIST_ORDER = compareByDescending<Application> { it.isPinned }
            .thenBy(String.CASE_INSENSITIVE_ORDER) { it.displayName }
    }
}