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

package com.kin.athena.presentation.screens.settings.subSettings.dns

import CustomDnsDialog
import android.annotation.SuppressLint
import androidx.activity.compose.LocalActivity
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Message
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AdsClick
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Games
import androidx.compose.material.icons.rounded.Man
import androidx.compose.material.icons.rounded.Numbers
import androidx.compose.material.icons.rounded.RemoveRedEye
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.rounded.Hardware
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.navigation.NavController
import androidx.work.WorkManager
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.constants.AppConstants
import com.kin.athena.core.utils.constants.PrivateDnsPresets
import com.kin.athena.presentation.config
import com.kin.athena.presentation.screens.settings.components.IconType
import com.kin.athena.presentation.screens.settings.components.ListDialog
import com.kin.athena.presentation.screens.settings.components.CustomListDialog
import com.kin.athena.presentation.screens.settings.components.SettingType
import com.kin.athena.presentation.screens.settings.components.SettingsBox
import com.kin.athena.presentation.screens.settings.components.SettingsScaffold
import com.kin.athena.presentation.components.PremiumFeatureChoiceDialog
import com.kin.athena.presentation.screens.settings.components.settingsContainer
import com.kin.athena.presentation.navigation.routes.SettingRoutes
import com.kin.athena.presentation.screens.settings.subSettings.dns.components.CustomBlocklistDialog
import com.kin.athena.presentation.screens.settings.subSettings.dns.components.DownloadDialog
import com.kin.athena.presentation.screens.settings.subSettings.dns.components.DownloadState
import com.kin.athena.presentation.screens.settings.subSettings.dns.components.PrivateDnsDialog
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.HostState
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabaseUpdateWorker
import com.kin.athena.domain.model.HostsStatus
import com.kin.athena.presentation.screens.settings.subSettings.dns.viewModel.BlockListViewModel
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import com.kin.athena.service.shizuku.PrivateDnsState
import com.kin.athena.service.vpn.network.util.NetworkConstants
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.material.icons.automirrored.rounded.List

@SuppressLint("StateFlowValueCalledInComposition")
@Composable
fun DnsScreen(
    navController: NavController,
    settings: SettingsViewModel,
    blockListViewModel: BlockListViewModel = hiltViewModel()
) {
    val doneNames = RuleDatabaseUpdateWorker.doneNames.collectAsState(initial = emptyList())
    val blockList = blockListViewModel.ruleDatabase.blockedCount.collectAsState()
    val context = LocalContext.current
    val hostsStatus by blockListViewModel.hostsStatus.collectAsState()
    val isRootMode = settings.settings.value.useRootMode == true
    // Shizuku mode filters through Android's Private DNS: a hostname of the user's own, or the preset the switches pick
    val isShizukuMode = settings.settings.value.useShizukuMode == true
    val privateDns by blockListViewModel.privateDns.collectAsState()
    val shizukuCategories = PrivateDnsPresets.parse(settings.settings.value.privateDnsCategories)
    val presetSwitches = PrivateDnsPresets.available() && settings.settings.value.privateDnsCustomHost.isBlank()

    fun switchState(listKey: String, vpnState: Boolean): Boolean =
        if (isShizukuMode) PrivateDnsPresets.Category.valueOf(listKey) in shizukuCategories else vpnState

    fun filterSwitch(listKey: String, vpnAction: (Boolean) -> Unit): (Boolean) -> Unit = { on ->
        if (isShizukuMode) {
            val category = PrivateDnsPresets.Category.valueOf(listKey)
            var categories = if (on) shizukuCategories + category else shizukuCategories - category
            // Ads Extreme is part of Ad Protection
            if (category == PrivateDnsPresets.Category.AD_PROTECTION && !on) categories = categories - PrivateDnsPresets.Category.ADS_EXTREME
            settings.update(settings.settings.value.copy(privateDnsCategories = PrivateDnsPresets.format(categories))) {
                blockListViewModel.onPrivateDnsChanged()
            }
        } else {
            vpnAction(on)
        }
    }
    val isDomainsLoading by blockListViewModel.isLoading.collectAsState()
    val isDomainsInitialized by blockListViewModel.isInitialized.collectAsState()
    val showDownloadDialog by blockListViewModel.showDownloadDialog.collectAsState()
    val downloadState by blockListViewModel.downloadState.collectAsState()
    val downloadProgress by blockListViewModel.downloadProgress.collectAsState()
    val downloadStage by blockListViewModel.downloadStage.collectAsState()
    val currentDownloadingRule by blockListViewModel.currentDownloadingRule.collectAsState()

    // Initialize doneNames with existing URLs from config (for migration support)
    LaunchedEffect(Unit) {
        val existingUrls = config.hosts.items.map { it.data }.filter { it.isNotEmpty() }
        if (existingUrls.isNotEmpty() && doneNames.value.isEmpty()) {
            RuleDatabaseUpdateWorker.doneNames.value = existingUrls.toMutableList()
            Logger.info("Initialized doneNames with ${existingUrls.size} URLs from config")
        }
    }

    // Local dialog state for premium feature choice
    var showPremiumDialog by remember { mutableStateOf(false) }
    
    // Local state to track immediate switch changes for UI responsiveness
    val localSwitchStates = remember { mutableStateMapOf<String, Boolean>() }
    
    // Track if we're actively updating domains (different from initial load)
    var isDomainUpdateInProgress by remember { mutableStateOf(false) }
    
    // Update auto-update interval and enabled state when DNS screen loads (in case settings changed)
    LaunchedEffect(settings.settings.value.autoUpdateInterval, settings.settings.value.autoUpdateEnabled) {
        AutoUpdateManager.ensureAutoUpdateScheduled(
            context,
            settings.settings.value.autoUpdateInterval,
            enabled = settings.settings.value.autoUpdateEnabled
        )
    }

    fun reloadDatabase() {
        // Use cache service to reload domains instead of direct database initialization
        blockListViewModel.refreshDomains()
    }

    fun updateList(enabled: Boolean, lists: List<String>, listKey: String) {
        if (lists.isEmpty()) {
            Logger.error("updateList: Lists parameter is empty")
            return
        }

        // Don't update switch state immediately - only update after successful download/removal

        // Migration: Detect and remove legacy URL if it exists for this list type
        val legacyUrl = when (listKey) {
            "MALWARE_PROTECTION" -> AppConstants.DnsBlockLists.Legacy.MALWARE_PROTECTION
            "AD_PROTECTION" -> AppConstants.DnsBlockLists.Legacy.AD_PROTECTION
            "PRIVACY_PROTECTION" -> AppConstants.DnsBlockLists.Legacy.PRIVACY_PROTECTION
            "GAMBLING_PROTECTION" -> AppConstants.DnsBlockLists.Legacy.GAMBLING_PROTECTION
            "ADULT_PROTECTION" -> AppConstants.DnsBlockLists.Legacy.ADULT_PROTECTION
            "SOCIAL_PROTECTION" -> AppConstants.DnsBlockLists.Legacy.SOCIAL_PROTECTION
            else -> null
        }

        // Show download dialog for enabling rules
        if (enabled) {
            val ruleName = when {
                lists.any { it in AppConstants.DnsBlockLists.MALWARE_PROTECTION } -> "Malware Protection"
                lists.any { it in AppConstants.DnsBlockLists.AD_PROTECTION } -> "Ad Protection"
                lists.any { it in AppConstants.DnsBlockLists.ADS_EXTREME } -> "Ads Extreme"
                lists.any { it in AppConstants.DnsBlockLists.PRIVACY_PROTECTION } -> "Privacy Protection"
                lists.any { it in AppConstants.DnsBlockLists.SOCIAL_PROTECTION } -> "Social Media"
                lists.any { it in AppConstants.DnsBlockLists.ADULT_PROTECTION } -> "Adult Content"
                lists.any { it in AppConstants.DnsBlockLists.GAMBLING_PROTECTION } -> "Gambling"
                else -> "Custom Rules"
            }
            blockListViewModel.startDownload(ruleName)
        }

        CoroutineScope(Dispatchers.IO).launch {
            try {
                withContext(Dispatchers.Main) {
                    isDomainUpdateInProgress = true
                }

                // Migration: Remove legacy URL if present (applies to both enable and disable)
                if (legacyUrl != null && legacyUrl in doneNames.value) {
                    Logger.info("Migration: Removing legacy URL: $legacyUrl")
                    config.removeURL(legacyUrl)
                    RuleDatabaseUpdateWorker.doneNames.value =
                        RuleDatabaseUpdateWorker.doneNames.value
                            .filter { it != legacyUrl }
                            .toMutableList()
                }

                if (enabled) {
                    // Add all URLs in the list
                    lists.forEach { url ->
                        config.addURL(url, url, HostState.DENY)
                        Logger.info("Added list: $url")
                    }
                } else {
                    // For disabling, remove all URLs in the list
                    lists.forEach { url ->
                        RuleDatabaseUpdateWorker.doneNames.value =
                            RuleDatabaseUpdateWorker.doneNames.value
                                .filter { it != url }
                                .toMutableList()
                        config.removeURL(url)
                        Logger.info("Removed list: $url")
                    }
                    // Update switch state immediately for disabling
                    withContext(Dispatchers.Main) {
                        localSwitchStates[listKey] = false
                    }
                }
                config.save()  // Persist changes to disk
                blockListViewModel.invalidateDomainsCache() // Invalidate cache for next load

                withContext(Dispatchers.Main) {
                    if (enabled) {
                        // Update all lists in the array
                        val workId = RuleDatabaseUpdateWorker.enqueueListUpdate(context, lists.toTypedArray())
                        Logger.debug { "[Blocklist] List $listKey enabled, downloading ${lists.size} URLs work=$workId" }

                        WorkManager.getInstance(context)
                            .getWorkInfoByIdLiveData(workId)
                            .observeForever { workInfo ->
                                if (workInfo != null) {
                                    // Update progress
                                    val progress = workInfo.progress.getInt("progress", 0)
                                    val stage = workInfo.progress.getString("stage") ?: ""
                                    blockListViewModel.updateProgress(progress, stage)

                                    // Check if finished
                                    if (workInfo.state.isFinished) {
                                        if (RuleDatabaseUpdateWorker.isSuccessful(workInfo)) {
                                            // Only turn switch ON after successful download
                                            localSwitchStates[listKey] = true
                                            blockListViewModel.downloadSuccess()
                                        } else {
                                            // Download failed, revert the config changes made earlier
                                            CoroutineScope(Dispatchers.IO).launch {
                                                try {
                                                    // Remove all URLs that were added
                                                    lists.forEach { url ->
                                                        config.removeURL(url)
                                                    }
                                                    config.save()
                                                    Logger.info("Reverted list additions")
                                                } catch (e: Exception) {
                                                    Logger.error("Failed to revert config: ${e.message}", e)
                                                }
                                            }

                                            // Show appropriate error
                                            if (!blockListViewModel.isNetworkAvailable()) {
                                                blockListViewModel.downloadNetworkError()
                                            } else {
                                                blockListViewModel.downloadError()
                                            }
                                        }
                                        isDomainUpdateInProgress = false
                                    }
                                }
                            }
                    } else {
                        // For disabling, refresh the domain cache and mark as complete
                        blockListViewModel.refreshDomains()
                        isDomainUpdateInProgress = false
                    }
                }

                // Only invalidate cache and update domains without full reload
                // This avoids downloading all blocklists when only one was changed
                blockListViewModel.invalidateDomainsCache()

                // For disabling, no need to download - just update the domain cache
                if (!enabled) {
                    blockListViewModel.refreshDomains()
                }
                // For enabling, the download happens in updateLists() callback

            } catch (e: Exception) {
                Logger.error("Failed to update lists: ${e.message}", e)

                withContext(Dispatchers.Main) {
                    isDomainUpdateInProgress = false

                    // Reset switch state to previous value on error
                    val previousState = lists.any { it in doneNames.value }
                    localSwitchStates[listKey] = previousState

                    // Show appropriate error dialog
                    if (enabled) {
                        if (!blockListViewModel.isNetworkAvailable()) {
                            blockListViewModel.downloadNetworkError()
                        } else if (blockListViewModel.isNetworkError(e)) {
                            blockListViewModel.downloadNetworkError()
                        } else {
                            blockListViewModel.downloadError()
                        }
                    }
                }
            }
        }
    }

    SettingsScaffold(
        settings = settings,
        title = stringResource(id = R.string.settings_dns),
        onBackNavClicked = { navController.navigateUp() }
    ) {
        if (isShizukuMode) {
            settingsContainer {
                PrivateDnsRows(settings, privateDns, presetSwitches, onChanged = { blockListViewModel.onPrivateDnsChanged() },
                    onReplace = { blockListViewModel.replaceOwnPrivateDns() })
            }
        } else settingsContainer {
            // Root mode uses the network's DNS: the server picker is for VPN mode
            SettingsBox(
                title = stringResource(R.string.dns_set_custom),
                description = stringResource(if (isRootMode) R.string.dns_root_server_desc else R.string.dns_set_custom_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Dns),
                isUsable = !isRootMode,
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    OnDNSClicked(settings, onExit)
                }
            )
            SettingsBox(
                title = stringResource(R.string.dns_captive_portal),
                description = stringResource(R.string.dns_captive_portal_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Wifi),
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.useNetworkDnsOnCaptivePortal,
                onSwitchEnabled = {
                    settings.update(settings.settings.value.copy(useNetworkDnsOnCaptivePortal = it))
                },
                // With the DNS server "Automatic" the network's own DNS answers anyway
                isEnabled = settings.settings.value.useRootMode != true && settings.settings.value.useShizukuMode != true &&
                    !settings.settings.value.useNetworkDns
            )
            // Auto-update interval setting
            val autoUpdateIntervals = listOf(
                6 * 60 * 60 * 1000L to stringResource(R.string.dns_auto_update_interval_6h),
                12 * 60 * 60 * 1000L to stringResource(R.string.dns_auto_update_interval_12h), 
                24 * 60 * 60 * 1000L to stringResource(R.string.dns_auto_update_interval_24h),
                3 * 24 * 60 * 60 * 1000L to stringResource(R.string.dns_auto_update_interval_3d),
                7 * 24 * 60 * 60 * 1000L to stringResource(R.string.dns_auto_update_interval_1w)
            )
            
            var showAutoUpdateDialog by remember { mutableStateOf(false) }
            
            // Function to get display text for current interval
            fun getCurrentIntervalText(): String {
                val currentInterval = settings.settings.value.autoUpdateInterval
                return autoUpdateIntervals.find { it.first == currentInterval }?.second
                    ?: if (currentInterval % (24 * 60 * 60 * 1000L) == 0L) {
                        "${currentInterval / (24 * 60 * 60 * 1000L)} days"
                    } else {
                        "${currentInterval / (60 * 60 * 1000L)} hours"
                    }
            }
            
            val autoUpdateStatus = if (settings.settings.value.autoUpdateEnabled) {
                stringResource(R.string.dns_auto_update_desc, getCurrentIntervalText())
            } else {
                stringResource(R.string.dns_auto_update_enabled_desc).replaceFirstChar { "Disabled" }
            }

            SettingsBox(
                title = stringResource(R.string.dns_auto_update_title),
                description = autoUpdateStatus,
                icon = IconType.VectorIcon(Icons.Rounded.Schedule),
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    showAutoUpdateDialog = true
                    onExit()
                }
            )

            if (showAutoUpdateDialog) {
                CustomListDialog(
                    text = stringResource(R.string.dns_auto_update_dialog_title),
                    onExit = { showAutoUpdateDialog = false }
                ) {
                    // Enable/Disable toggle
                    item {
                        SettingsBox(
                            title = stringResource(R.string.dns_auto_update_enabled_title),
                            description = stringResource(R.string.dns_auto_update_enabled_desc),
                            actionType = SettingType.SWITCH,
                            variable = settings.settings.value.autoUpdateEnabled,
                            // The auto-update follows the setting in the LaunchedEffect above
                            onSwitchEnabled = { enabled ->
                                settings.update(settings.settings.value.copy(autoUpdateEnabled = enabled))
                            }
                        )
                    }

                    // Interval options (only shown when enabled)
                    if (settings.settings.value.autoUpdateEnabled) {
                        autoUpdateIntervals.forEach { (interval, label) ->
                            item {
                                SettingsBox(
                                    size = 8.dp,
                                    title = label,
                                    description = stringResource(R.string.dns_auto_update_description_template, label.lowercase()),
                                    actionType = SettingType.RADIOBUTTON,
                                    variable = settings.settings.value.autoUpdateInterval == interval,
                                    onSwitchEnabled = {
                                        if (it) {
                                            settings.update(settings.settings.value.copy(autoUpdateInterval = interval))
                                        }
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }
        settingsContainer {
            LaunchedEffect(doneNames.value) {
                CoroutineScope(Dispatchers.IO).launch {
                    reloadDatabase()
                }
            }

            SettingsBox(
                title = stringResource(id = R.string.dns_malware_protection),
                description = stringResource(id = R.string.dns_malware_protection_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Security),
                actionType = SettingType.SWITCH,
                isUsable = !isShizukuMode || presetSwitches,
                variable = switchState("MALWARE_PROTECTION", localSwitchStates["MALWARE_PROTECTION"]
                    ?: (AppConstants.DnsBlockLists.MALWARE_PROTECTION.any { it in doneNames.value }
                        || AppConstants.DnsBlockLists.Legacy.MALWARE_PROTECTION in doneNames.value)),
                onSwitchEnabled = filterSwitch("MALWARE_PROTECTION") {
                    updateList(it, AppConstants.DnsBlockLists.MALWARE_PROTECTION, "MALWARE_PROTECTION")
                }
            )
            SettingsBox(
                title = stringResource(id = R.string.dns_ad_protection),
                description = stringResource(id = R.string.dns_ad_blocker_desc),
                icon = IconType.VectorIcon(Icons.Rounded.AdsClick),
                actionType = SettingType.SWITCH,
                isUsable = !isShizukuMode || presetSwitches,
                variable = switchState("AD_PROTECTION", localSwitchStates["AD_PROTECTION"]
                    ?: (AppConstants.DnsBlockLists.AD_PROTECTION.any { it in doneNames.value }
                        || AppConstants.DnsBlockLists.Legacy.AD_PROTECTION in doneNames.value)),
                onSwitchEnabled = filterSwitch("AD_PROTECTION") {
                    if (!it) {
                        // If disabling ads protection, also disable ads extreme
                        localSwitchStates["ADS_EXTREME"] = false
                        updateList(false, AppConstants.DnsBlockLists.ADS_EXTREME, "ADS_EXTREME")
                    }
                    updateList(it, AppConstants.DnsBlockLists.AD_PROTECTION, "AD_PROTECTION")
                }
            )
            
            // Ads Extreme setting - only show when Ad Protection is enabled
            val isAdProtectionEnabled = if (isShizukuMode) PrivateDnsPresets.Category.AD_PROTECTION in shizukuCategories else localSwitchStates["AD_PROTECTION"]
                ?: (AppConstants.DnsBlockLists.AD_PROTECTION.any { it in doneNames.value }
                    || AppConstants.DnsBlockLists.Legacy.AD_PROTECTION in doneNames.value)
            
            if (isAdProtectionEnabled) {
                SettingsBox(
                    title = stringResource(id = R.string.dns_ads_extreme),
                    description = stringResource(id = R.string.dns_ads_extreme_desc),
                    icon = IconType.VectorIcon(Icons.Rounded.Hardware),
                    actionType = SettingType.SWITCH,
                    isUsable = !isShizukuMode || presetSwitches,
                    variable = switchState("ADS_EXTREME", localSwitchStates["ADS_EXTREME"]
                        ?: (AppConstants.DnsBlockLists.ADS_EXTREME.any { it in doneNames.value })),
                    onSwitchEnabled = filterSwitch("ADS_EXTREME") {
                        updateList(it, AppConstants.DnsBlockLists.ADS_EXTREME, "ADS_EXTREME")
                    }
                )
            }
            SettingsBox(
                title = stringResource(id = R.string.dns_block_trackers),
                description = stringResource(id = R.string.dns_block_trackers_desc),
                icon = IconType.VectorIcon(Icons.Rounded.RemoveRedEye),
                actionType = SettingType.SWITCH,
                isUsable = !isShizukuMode || presetSwitches,
                variable = switchState("PRIVACY_PROTECTION", localSwitchStates["PRIVACY_PROTECTION"]
                    ?: (AppConstants.DnsBlockLists.PRIVACY_PROTECTION.any { it in doneNames.value }
                        || AppConstants.DnsBlockLists.Legacy.PRIVACY_PROTECTION in doneNames.value)),
                onSwitchEnabled = filterSwitch("PRIVACY_PROTECTION") {
                    updateList(it, AppConstants.DnsBlockLists.PRIVACY_PROTECTION, "PRIVACY_PROTECTION")
                }
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.dns_social_media),
                description = stringResource(id = R.string.dns_social_media_desc),
                icon = IconType.VectorIcon(Icons.AutoMirrored.Rounded.Message),
                actionType = SettingType.SWITCH,
                isUsable = !isShizukuMode || presetSwitches,
                variable = switchState("SOCIAL_PROTECTION", localSwitchStates["SOCIAL_PROTECTION"]
                    ?: (AppConstants.DnsBlockLists.SOCIAL_PROTECTION.any { it in doneNames.value }
                        || AppConstants.DnsBlockLists.Legacy.SOCIAL_PROTECTION in doneNames.value)),
                onSwitchEnabled = filterSwitch("SOCIAL_PROTECTION") {
                    updateList(it, AppConstants.DnsBlockLists.SOCIAL_PROTECTION, "SOCIAL_PROTECTION")
                }
            )
            SettingsBox(
                title = stringResource(id = R.string.dns_adult_content),
                description = stringResource(id = R.string.dns_block_adult),
                icon = IconType.VectorIcon(Icons.Rounded.Man),
                actionType = SettingType.SWITCH,
                isUsable = !isShizukuMode || presetSwitches,
                variable = switchState("ADULT_PROTECTION", localSwitchStates["ADULT_PROTECTION"]
                    ?: (AppConstants.DnsBlockLists.ADULT_PROTECTION.any { it in doneNames.value }
                        || AppConstants.DnsBlockLists.Legacy.ADULT_PROTECTION in doneNames.value)),
                onSwitchEnabled = filterSwitch("ADULT_PROTECTION") {
                    updateList(it, AppConstants.DnsBlockLists.ADULT_PROTECTION, "ADULT_PROTECTION")
                }
            )
            SettingsBox(
                title = stringResource(id = R.string.dns_gambling),
                description = stringResource(id = R.string.dns_block_gambling),
                icon = IconType.VectorIcon(Icons.Rounded.Games),
                actionType = SettingType.SWITCH,
                isUsable = !isShizukuMode || presetSwitches,
                variable = switchState("GAMBLING_PROTECTION", localSwitchStates["GAMBLING_PROTECTION"]
                    ?: (AppConstants.DnsBlockLists.GAMBLING_PROTECTION.any { it in doneNames.value }
                        || AppConstants.DnsBlockLists.Legacy.GAMBLING_PROTECTION in doneNames.value)),
                onSwitchEnabled = filterSwitch("GAMBLING_PROTECTION") {
                    updateList(it, AppConstants.DnsBlockLists.GAMBLING_PROTECTION, "GAMBLING_PROTECTION")
                }
            )
        }

        settingsContainer {
            val customBlocklistTitle = stringResource(id = R.string.blocklist_custom)
            val customBlocklistDescription = stringResource(R.string.blocklist_custom_desc)
            
            SettingsBox(
                title = customBlocklistTitle + " " + stringResource(id = R.string.premium_feature_indicator),
                description = if (isShizukuMode) stringResource(R.string.dns_vpn_mode_only) else customBlocklistDescription,
                icon = IconType.VectorIcon(Icons.Rounded.Add),
                isUsable = !isShizukuMode,
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    Logger.debug { "[UI] Custom blocklist action composable called" }
                    val isOwned = settings.isProductOwned("custom_blocklist")
                    if (!settings.settings.value.premiumUnlocked && !isOwned) {
                        showPremiumDialog = true
                    } else {
                        navController.navigate(SettingRoutes.CustomBlocklist.route)
                    }
                    onExit()
                },
            )
            SettingsBox(
                title = stringResource(R.string.dns_domain_management_title),
                description = stringResource(if (isShizukuMode) R.string.dns_vpn_mode_only else R.string.dns_domain_management_desc),
                icon = IconType.VectorIcon(Icons.AutoMirrored.Rounded.List),
                isUsable = !isShizukuMode,
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    navController.navigate(SettingRoutes.DomainManagement.route)
                    onExit()
                }
            )
            SettingsBox(
                title = stringResource(id = R.string.dns_blocked_domains),
                description = run {
                    val currentCount = blockList.value
                    val status = hostsStatus
                    when {
                        isRootMode && status is HostsStatus.Applied -> stringResource(
                            if (status.subdomains) R.string.dns_root_filter_count else R.string.dns_root_hosts_exact,
                            java.text.DecimalFormat("#,###").format(status.names)
                        )
                        isRootMode && status is HostsStatus.Failed -> stringResource(R.string.dns_root_hosts_failed, status.reason)
                        currentCount > 0 -> {
                            val formatter = java.text.DecimalFormat("#,###")
                            pluralStringResource(R.plurals.dns_domains_blocked, currentCount, formatter.format(currentCount))
                        }
                        isDomainUpdateInProgress -> stringResource(R.string.dns_domains_updating)
                        isDomainsLoading && !isDomainsInitialized -> stringResource(R.string.dns_domains_loading)
                        else -> stringResource(R.string.dns_domains_none_loaded)
                    }
                },
                icon = IconType.VectorIcon(Icons.Rounded.Numbers),
                actionType = SettingType.TEXT,
                // No DNS passes through Athena in Shizuku mode
                isEnabled = !isShizukuMode
            )
        }
    }
    // Download Dialog
    DownloadDialog(
        // The rule name is also the key the retry below reads, so it is only translated here
        title = when (currentDownloadingRule) {
            "Malware Protection" -> stringResource(R.string.dns_malware_protection)
            "Ad Protection" -> stringResource(R.string.dns_ad_protection)
            "Ads Extreme" -> stringResource(R.string.dns_ads_extreme)
            "Privacy Protection" -> stringResource(R.string.dns_block_trackers)
            "Social Media" -> stringResource(R.string.dns_social_media)
            "Adult Content" -> stringResource(R.string.dns_adult_content)
            "Gambling" -> stringResource(R.string.dns_gambling)
            null -> stringResource(R.string.dns_downloading_rules)
            else -> stringResource(R.string.dns_custom_rules)
        },
        isVisible = showDownloadDialog,
        downloadState = downloadState ?: DownloadState.Downloading,
        progress = downloadProgress,
        stage = downloadStage,
        onDismiss = { blockListViewModel.dismissDownloadDialog() },
        onRetry = {
            currentDownloadingRule?.let { ruleName ->
                val (listConstants, listKey) = when (ruleName) {
                    "Malware Protection" -> AppConstants.DnsBlockLists.MALWARE_PROTECTION to "MALWARE_PROTECTION"
                    "Ad Protection" -> AppConstants.DnsBlockLists.AD_PROTECTION to "AD_PROTECTION"
                    "Ads Extreme" -> AppConstants.DnsBlockLists.ADS_EXTREME to "ADS_EXTREME"
                    "Privacy Protection" -> AppConstants.DnsBlockLists.PRIVACY_PROTECTION to "PRIVACY_PROTECTION"
                    "Social Media" -> AppConstants.DnsBlockLists.SOCIAL_PROTECTION to "SOCIAL_PROTECTION"
                    "Adult Content" -> AppConstants.DnsBlockLists.ADULT_PROTECTION to "ADULT_PROTECTION"
                    "Gambling" -> AppConstants.DnsBlockLists.GAMBLING_PROTECTION to "GAMBLING_PROTECTION"
                    else -> emptyList<String>() to ""
                }
                if (listConstants.isNotEmpty()) {
                    updateList(true, listConstants, listKey)
                }
            }
        }
    )
    
    // Premium Feature Choice Dialog
    val activity = LocalActivity.current
    if (showPremiumDialog) {
        PremiumFeatureChoiceDialog(
            featureName = stringResource(R.string.blocklist_custom),
            featureDescription = stringResource(R.string.blocklist_custom_desc),
            singleFeaturePrice = settings.getProductPrice("custom_blocklist"),
            fullPremiumPrice = settings.getProductPrice("all_features"),
            onSingleFeaturePurchase = { 
                settings.startBilling(activity, "custom_blocklist") {
                    navController.navigate(SettingRoutes.CustomBlocklist.route)
                }
                showPremiumDialog = false
            },
            onFullPremiumPurchase = { 
                settings.startBilling(activity, "all_features") {
                    settings.update(settings.settings.value.copy(premiumUnlocked = true))
                    navController.navigate(SettingRoutes.CustomBlocklist.route)
                }
                showPremiumDialog = false
            },
            onDismiss = { showPremiumDialog = false }
        )
    }
}

/** Shizuku mode: the Private DNS hostname with its state, the user's own Private DNS if kept, and what needs VPN mode. */
@Composable
private fun PrivateDnsRows(
    settings: SettingsViewModel,
    state: PrivateDnsState,
    presetSwitches: Boolean,
    onChanged: () -> Unit,
    onReplace: () -> Unit
) {
    val customHost = settings.settings.value.privateDnsCustomHost
    val host = customHost.ifBlank {
        PrivateDnsPresets.forCategories(PrivateDnsPresets.parse(settings.settings.value.privateDnsCategories))?.host.orEmpty()
    }
    val label = PrivateDnsPresets.forHost(host)?.let { stringResource(R.string.dns_private_dns_preset, host, it.provider.label) } ?: host
    SettingsBox(
        title = stringResource(R.string.dns_private_dns),
        description = when {
            host.isEmpty() -> stringResource(R.string.dns_private_dns_not_set)
            state is PrivateDnsState.Managed -> stringResource(R.string.dns_private_dns_managed)
            state is PrivateDnsState.NeedsShizuku -> stringResource(R.string.dns_private_dns_needs_shizuku, label)
            state is PrivateDnsState.Checking -> stringResource(R.string.dns_private_dns_checking, label)
            state is PrivateDnsState.Active -> stringResource(R.string.dns_private_dns_active, label)
            state is PrivateDnsState.Paused -> stringResource(R.string.dns_private_dns_paused, label)
            state is PrivateDnsState.PausedForVpn -> stringResource(R.string.dns_private_dns_paused_vpn, label)
            state is PrivateDnsState.PausedForShizuku -> stringResource(R.string.dns_private_dns_paused_shizuku, label)
            state is PrivateDnsState.NoPermission -> stringResource(R.string.dns_private_dns_no_permission, label)
            // The row below says whose Private DNS is in use
            state is PrivateDnsState.OwnInUse -> label
            else -> stringResource(R.string.dns_private_dns_off, label)
        },
        icon = IconType.VectorIcon(Icons.Rounded.Dns),
        actionType = SettingType.CUSTOM,
        customAction = { onExit ->
            PrivateDnsDialog(host = customHost, onExit = onExit) { newHost ->
                settings.update(settings.settings.value.copy(privateDnsCustomHost = newHost)) { onChanged() }
            }
        }
    )
    // Kept until the user taps: never replaced without asking
    if (state is PrivateDnsState.OwnInUse) {
        SettingsBox(
            title = stringResource(if (state.host != null) R.string.dns_private_dns_own else R.string.dns_private_dns_changed),
            description = if (state.host != null) stringResource(R.string.dns_private_dns_own_desc, state.host, state.athenaHost)
                else stringResource(R.string.dns_private_dns_changed_desc, state.athenaHost),
            icon = IconType.VectorIcon(Icons.Rounded.Security),
            actionType = SettingType.CUSTOM,
            customAction = { onExit ->
                onReplace()
                onExit()
            }
        )
    }
    SettingsBox(
        title = stringResource(R.string.dns_shizuku_mode),
        description = stringResource(if (presetSwitches) R.string.dns_shizuku_limits_presets else R.string.dns_shizuku_limits),
        actionType = SettingType.TEXT
    )
}

@Composable
private fun OnDNSClicked(settings: SettingsViewModel, onExit: () -> Unit) {
    val list = NetworkConstants.DNS_SERVERS
    var useCustom = true

    list.forEach { dns ->
        if (
            settings.settings.value.dnsServer1 == dns.ipv4Primary ||
            settings.settings.value.dnsServer1 == dns.ipv4Primary &&
            settings.settings.value.dnsServer2 == dns.ipv4Primary ||
            settings.settings.value.dnsServer2 == dns.ipv4Primary
        ) {
            useCustom = false
        }
    }

    ListDialog(
        text = stringResource(R.string.settings_dns),
        list = list,
        onExit = onExit,
        extractDisplayData = { it },
        headerItem = {
            SettingsBox(
                size = 8.dp,
                title = stringResource(R.string.dns_automatic),
                description = stringResource(R.string.dns_automatic_desc),
                actionType = SettingType.RADIOBUTTON,
                variable = settings.settings.value.useNetworkDns,
                onSwitchEnabled = {
                    settings.update(settings.settings.value.copy(useNetworkDns = true))
                }
            )
        },
        customItem = {
            SettingsBox(
                size = 8.dp,
                title = stringResource(R.string.dns_custom),
                description = stringResource(R.string.dns_set_custom),
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    CustomDnsDialog(
                        onExit = onExit,
                        dns1v4Key = if (useCustom) settings.settings.value.dnsServer1 else null,
                        dns2v4Key = if (useCustom) settings.settings.value.dnsServer2 else null,
                        dns1v6Key = if (useCustom) settings.settings.value.dnsServer1v6 else null,
                        dns2v6Key = if (useCustom) settings.settings.value.dnsServer2v6 else null,
                        onDone = { dns1v4, dns2v4, dns1v6, dns2v6 ->
                            settings.update(settings.settings.value.copy(
                                useNetworkDns = false,
                                dnsServer1 = dns1v4,
                                dnsServer2 = dns2v4,
                                dnsServer1v6 = dns1v6,
                                dnsServer2v6 = dns2v6
                            ))
                        }
                    )
                }
            )
        },
        setting = { displayData ->
            SettingsBox(
                size = 8.dp,
                title = displayData.name,
                description = displayData.ipv4Primary,
                actionType = SettingType.RADIOBUTTON,
                variable = !settings.settings.value.useNetworkDns && settings.settings.value.dnsServer1 == displayData.ipv4Primary,
                onSwitchEnabled = {
                    settings.update(settings.settings.value.copy(
                        useNetworkDns = false,
                        dnsServer1 = displayData.ipv4Primary,
                        dnsServer2 = displayData.ipv4Secondary,
                        dnsServer1v6 = displayData.ipv6Primary,
                        dnsServer2v6 = displayData.ipv6Secondary
                    ))
                }
            )
        }
    )
}

// Data class for auto-update options
data class AutoUpdateOption(
    val interval: Long,
    val label: String
)
