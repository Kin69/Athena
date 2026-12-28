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

package com.kin.athena.presentation.screens.details

import androidx.compose.material.icons.rounded.CalendarToday
import androidx.compose.material.icons.rounded.Tag
import androidx.compose.material.icons.rounded.Key
import androidx.compose.runtime.remember
import androidx.compose.foundation.lazy.items
import com.kin.athena.presentation.screens.settings.components.InfoRow
import com.kin.athena.presentation.screens.settings.components.ChoiceDialog
import android.content.Context
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.InstallMobile
import androidx.compose.material.icons.rounded.Update
import androidx.compose.material.icons.rounded.VpnLock
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.outlined.PushPin
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import com.kin.athena.data.cache.AppIcon
import com.kin.athena.presentation.components.rememberAppIcon
import com.kin.athena.presentation.components.rememberIconRequest
import com.kin.athena.presentation.components.rememberImage
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.navigation.NavController
import com.kin.athena.R
import com.kin.athena.service.shizuku.BlockKind
import com.kin.athena.core.utils.extensions.getAppNameFromPackage
import com.kin.athena.core.utils.extensions.getApplicationName
import com.kin.athena.core.utils.extensions.getPermissions
import com.kin.athena.core.utils.extensions.safeNavigate
import com.kin.athena.core.utils.extensions.toFormattedDateTime
import com.kin.athena.core.utils.extensions.toPackageInfo
import com.kin.athena.domain.model.Application
import com.kin.athena.presentation.components.CircleWrapper
import com.kin.athena.presentation.components.material.MaterialBar
import com.kin.athena.presentation.components.material.MaterialScaffold
import com.kin.athena.presentation.components.material.MaterialText
import com.kin.athena.presentation.navigation.routes.LogRoutes
import com.kin.athena.presentation.screens.details.components.NetworkOption
import com.kin.athena.presentation.screens.details.viewModel.DetailsUiState
import com.kin.athena.presentation.screens.details.viewModel.DetailsViewModel
import com.kin.athena.presentation.screens.settings.components.IconType
import com.kin.athena.presentation.screens.settings.components.RenderCustomIcon
import com.kin.athena.presentation.screens.settings.components.SettingType
import com.kin.athena.presentation.screens.settings.components.SettingsBox
import com.kin.athena.presentation.screens.settings.components.settingsContainer
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import com.kin.athena.core.utils.extensions.installerOf
import androidx.compose.material.icons.automirrored.rounded.ArrowForwardIos

@Composable
fun DetailsScreen(
    viewModel: DetailsViewModel = hiltViewModel(),
    onBack: () -> Unit,
    settings: SettingsViewModel,
    navController: NavController,
    homeViewModel: com.kin.athena.presentation.screens.home.viewModel.HomeViewModel,
) {
    val uiState = viewModel.uiState.value
    val context = LocalContext.current

    when (uiState) {
        is DetailsUiState.Success -> { ApplicationContent(application = uiState.application, context = context, onBack, viewModel, settings, navController, homeViewModel) }
        else -> { /* Don't do anything */ }
    }
}


@Composable
fun ApplicationContent(application: Application, context: Context, onBack: () -> Unit, viewModel: DetailsViewModel, settings: SettingsViewModel, navController: NavController, homeViewModel: com.kin.athena.presentation.screens.home.viewModel.HomeViewModel) {
    MaterialScaffold(
        topBar = {
            MaterialBar(
                title = stringResource(id = R.string.details_title),
                onBackNavClicked = { onBack() }
            )
        },
        content = {
            PackageDetails(packageEntity = application, context = context, viewModel = viewModel, settings = settings, navController = navController, homeViewModel = homeViewModel)
        }
    )
}

@Suppress("DEPRECATION")
@Composable
private fun PackageDetails(
    viewModel: DetailsViewModel,
    packageEntity: Application,
    context: Context,
    settings: SettingsViewModel,
    navController: NavController,
    homeViewModel: com.kin.athena.presentation.screens.home.viewModel.HomeViewModel
) {
    val topDomainsAndIps by viewModel.topDomainsAndIps.collectAsStateWithLifecycle()
    val packageInfo = packageEntity.toPackageInfo(context.packageManager)
    val title = packageEntity.getApplicationName(context.packageManager)

    val iconRequest = rememberIconRequest(
        size = 68.dp,
        useDynamicIcon = settings.settings.value.useDynamicIcons,
        tintColor = MaterialTheme.colorScheme.onSurface
    )
    val icon = rememberAppIcon(homeViewModel.iconCache, packageEntity, iconRequest)

    @Composable
    fun showIcon() {
        // Its space is kept while it loads, so the title does not move
        if (icon != AppIcon.Missing) {
            Spacer(modifier = Modifier.height(48.dp))
            val image = icon.rememberImage()
            if (image != null) {
                Image(
                    bitmap = image,
                    contentDescription = null,
                    modifier = Modifier
                        .size(68.dp)
                )
            } else {
                Spacer(modifier = Modifier.size(68.dp))
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }

    LazyColumn(
        contentPadding = PaddingValues(start = 16.dp, top = 8.dp, end = 16.dp, bottom = 16.dp),
        verticalArrangement = Arrangement.spacedBy(28.dp)
    ) {
        item {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally

            ) {
                if (settings.settings.value.useDynamicIcons) {
                    CircleWrapper(
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        size = 7.dp
                    ) {
                        showIcon()
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                } else {
                    showIcon()
                }
                title?.let {
                    MaterialText(
                        title = title,
                        description = packageEntity.packageID,
                        center = true,
                        titleSize = 22.sp,
                        descriptionSize = 13.sp
                    )
                }
            }
        }
        item {
            // Check protection mode
            val isRootMode = settings.settings.value.useRootMode == true
            val isShizukuMode = settings.settings.value.useShizukuMode == true
            val allowed = stringResource(id = R.string.network_allowed)
            val blocked = stringResource(id = R.string.network_blocked)

            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center
                ) {
                    if (!packageEntity.bypassVpn) {
                        // Show WiFi button only if not bypassing VPN
                        NetworkOption(
                            icon = if (packageEntity.internetAccess) Icons.Rounded.Wifi else Icons.Rounded.WifiOff,
                            label = stringResource(id = R.string.network_wifi),
                            cornerShape = RoundedCornerShape(topStart = 32.dp, bottomStart = 32.dp),
                            onClick = {
                                val updated = packageEntity.copy(internetAccess = !packageEntity.internetAccess)
                                viewModel.updatePackage(updated)
                                homeViewModel.updatePackage(updated, updateUI = true)
                            },
                            color = if (packageEntity.internetAccess) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                            state = if (packageEntity.internetAccess) allowed else blocked
                        )
                        Spacer(modifier = Modifier.width(1.dp))
                    }

                    // Only show VPN bypass option when NOT in root mode and NOT in Shizuku mode
                    if (!isRootMode && !isShizukuMode) {
                        NetworkOption(
                            icon = Icons.Rounded.VpnLock,
                            label = stringResource(id = R.string.network_bypass_vpn),
                            cornerShape = if (packageEntity.bypassVpn) {
                                RoundedCornerShape(32.dp)
                            } else {
                                RoundedCornerShape(0.dp)
                            },
                            onClick = {
                                val updated = packageEntity.copy(bypassVpn = !packageEntity.bypassVpn)
                                viewModel.updatePackage(updated)
                                homeViewModel.updatePackage(updated, updateUI = true)
                            },
                            color = if (packageEntity.bypassVpn) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                            // Whether bypass is on, said in words like the Wi-Fi and mobile data states
                            state = stringResource(if (packageEntity.bypassVpn) R.string.home_firewall_state_on else R.string.home_firewall_state_off)
                        )
                    }

                    if (!packageEntity.bypassVpn) {
                        // Show Cellular button only if not bypassing VPN
                        Spacer(modifier = Modifier.width(1.dp))
                        NetworkOption(
                            icon = ImageVector.vectorResource(if (packageEntity.cellularAccess) R.drawable.ic_net_cellular else R.drawable.ic_net_cellular_off),
                            label = stringResource(id = if (isShizukuMode) R.string.network_cellular_shizuku else R.string.network_cellular),
                            cornerShape = RoundedCornerShape(topEnd = 32.dp, bottomEnd = 32.dp),
                            onClick = {
                                val updated = packageEntity.copy(cellularAccess = !packageEntity.cellularAccess)
                                viewModel.updatePackage(updated)
                                homeViewModel.updatePackage(updated, updateUI = true)
                            },
                            color = if (packageEntity.cellularAccess) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                            state = if (packageEntity.cellularAccess) allowed else blocked
                        )
                    }
                }

                // What a block on one network does in Shizuku mode
                val shizukuKind = homeViewModel.shizukuController.appStatus.collectAsState().value[packageEntity.packageID]?.kind
                val shizukuHint = when {
                    !isShizukuMode || packageEntity.bypassVpn -> null
                    // Shares its uid with an app blocked on the other network
                    shizukuKind == BlockKind.ALL -> null
                    !packageEntity.cellularAccess && packageEntity.internetAccess -> R.string.details_shizuku_cellular_hint
                    !packageEntity.internetAccess && packageEntity.cellularAccess -> R.string.details_shizuku_wifi_hint
                    else -> null
                }
                shizukuHint?.let {
                    Text(
                        text = stringResource(id = it),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 24.dp, top = 12.dp, end = 24.dp)
                    )
                }
            }
        }
        settingsContainer {
            SettingsBox(
                icon = IconType.VectorIcon(if (packageEntity.isPinned) Icons.Filled.PushPin else Icons.Outlined.PushPin),
                title = if (packageEntity.isPinned) stringResource(id = R.string.details_unpin) else stringResource(id = R.string.details_pin),
                description = if (packageEntity.isPinned) stringResource(id = R.string.details_pinned_desc) else stringResource(id = R.string.details_pin_desc),
                actionType = SettingType.SWITCH,
                variable = packageEntity.isPinned,
                onSwitchEnabled = {
                    homeViewModel.togglePinned(packageEntity)
                }
            )
        }
        packageInfo?.let {
            settingsContainer {
                SettingsBox(
                    icon = IconType.VectorIcon(Icons.Rounded.Tag),
                    title = stringResource(id = R.string.details_uid),
                    description = packageEntity.uid.toString(),
                    actionType = SettingType.TEXT
                )
                SettingsBox(
                    icon = IconType.VectorIcon(Icons.Rounded.Info),
                    title = stringResource(id = R.string.details_version),
                    description = it.versionName,
                    actionType = SettingType.TEXT
                )
            }
            settingsContainer {
                SettingsBox(
                    icon = IconType.VectorIcon(Icons.Rounded.CalendarToday),
                    title = stringResource(id = R.string.details_installation_time),
                    description = it.firstInstallTime.toFormattedDateTime(),
                    actionType = SettingType.TEXT
                )
                SettingsBox(
                    icon = IconType.VectorIcon(Icons.Rounded.Update),
                    title = stringResource(id = R.string.details_last_updated),
                    description = it.lastUpdateTime.toFormattedDateTime(),
                    actionType = SettingType.TEXT
                )
            }
            // Empty too when the app was uninstalled while this screen is open
            val permissions = packageEntity.getPermissions(context.packageManager).orEmpty()
            settingsContainer {
                SettingsBox(
                    icon = IconType.VectorIcon(Icons.Rounded.Key),
                    title = stringResource(id = R.string.details_permissions),
                    description = permissions.size.toString(),
                    actionType = SettingType.CUSTOM,
                    customAction = { onExit ->
                        if (permissions.isNotEmpty()) {
                            val allowed = stringResource(R.string.network_allowed)
                            ChoiceDialog(title = stringResource(R.string.details_permissions), onExit = onExit) {
                                items(permissions) { permission ->
                                    InfoRow(
                                        title = permission.label,
                                        // Some have no words of their own, only the name
                                        subtitle = permission.name.takeIf { it != permission.label },
                                        checkedText = allowed.takeIf { permission.isGranted }
                                    )
                                }
                            }
                        }
                    },
                    customButton = {
                        if (permissions.isNotEmpty()) {
                            RenderCustomIcon()
                        }
                    }
                )
                val installedBy =
                    context.packageManager.installerOf(packageEntity.packageID)
                        ?.let { context.getAppNameFromPackage(it) }

                SettingsBox(
                    icon = IconType.VectorIcon(Icons.Rounded.InstallMobile),
                    title = stringResource(id = R.string.details_installed),
                    isEnabled = installedBy != null,
                    description = installedBy,
                    actionType = SettingType.TEXT
                )
            }
            settingsContainer {
                if (topDomainsAndIps.isNotEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(MaterialTheme.colorScheme.surfaceContainer)
                            .padding(16.dp),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Text(
                            text = stringResource(R.string.details_most_connections),
                            textAlign = TextAlign.Center,
                            fontSize = 16.sp,
                            fontWeight = FontWeight(530)
                        )
                        Spacer(modifier = Modifier.height(16.dp))
                        Column(
                            modifier = Modifier.clip(RoundedCornerShape(16.dp))
                        ) {
                            topDomainsAndIps.forEach { pair: Triple<String, Int, String> ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                                        .padding(16.dp)
                                        .clickable {
                                            navController.safeNavigate(LogRoutes.Packet.createRoute(pair.third.toInt()))
                                        },
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = pair.first,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Spacer(modifier = Modifier.width(20.dp))
                                    Text(text = pair.second.toString())
                                    Spacer(modifier = Modifier.width(20.dp))
                                    Icon(
                                        imageVector = Icons.AutoMirrored.Rounded.ArrowForwardIos,
                                        contentDescription = null,
                                        modifier = Modifier.scale(0.6f)
                                    )
                                }
                                Spacer(modifier = Modifier.height(1.dp))
                            }
                        }
                    }
                }
            }
        }
    }
}