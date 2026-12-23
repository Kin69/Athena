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

package com.kin.athena.presentation.screens.home

import androidx.compose.ui.semantics.contentDescription
import com.kin.athena.presentation.screens.home.components.NetworkKind
import com.kin.athena.presentation.screens.home.components.AnimatedNetworkIcon
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.text.TextAutoSize
import com.kin.athena.presentation.theme.isLight
import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.snapshotFlow
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.VpnLock
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.ui.draw.alpha
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.sp
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.size
import com.kin.athena.R
import com.kin.athena.core.utils.extensions.*
import com.kin.athena.core.utils.isDeviceRooted
import com.kin.athena.core.utils.isRootGranted
import com.kin.athena.core.utils.ShizukuUtils
import com.kin.athena.domain.model.Application
import com.kin.athena.presentation.components.PermissionModal
import com.kin.athena.presentation.components.ComprehensivePermissionModal
import com.kin.athena.presentation.components.OnboardingOverlay
import com.kin.athena.presentation.components.material.MaterialButton
import com.kin.athena.presentation.components.material.MaterialScaffold
import com.kin.athena.presentation.screens.home.components.BottomMenu
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import com.kin.athena.presentation.screens.home.components.SearchBar
import com.kin.athena.presentation.screens.home.viewModel.HomeViewModel
import com.kin.athena.presentation.screens.home.viewModel.ApplicationListState
import android.graphics.drawable.Drawable
import android.os.SystemClock
import android.view.ViewTreeObserver
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import com.kin.athena.presentation.screens.settings.components.settingsGroup
import com.kin.athena.presentation.screens.settings.components.IconType
import com.kin.athena.presentation.screens.settings.components.SettingDialog
import com.kin.athena.presentation.screens.settings.components.SettingType
import com.kin.athena.presentation.screens.settings.components.SettingsBox
import com.kin.athena.presentation.components.material.MaterialText
import com.kin.athena.presentation.screens.home.components.RootStatusLine
import com.kin.athena.presentation.screens.home.components.message
import com.kin.athena.presentation.screens.home.components.ShizukuStatusLine
import com.kin.athena.service.shizuku.ShizukuState
import com.kin.athena.presentation.components.CircleWrapper
import androidx.compose.foundation.Image
import androidx.compose.ui.graphics.ImageBitmap
import com.kin.athena.data.cache.AppIcon
import com.kin.athena.presentation.components.rememberAppIcon
import com.kin.athena.presentation.components.rememberIconRequest
import com.kin.athena.presentation.components.rememberImage
import androidx.compose.ui.res.dimensionResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.runtime.*
import androidx.compose.runtime.snapshots.SnapshotStateMap
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.SpringSpec
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.FastOutLinearInEasing
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.outlined.PushPin
import com.kin.athena.core.logging.Logger
import com.kin.athena.service.firewall.utils.FirewallStatus
import com.kin.athena.service.utils.manager.FirewallMode
import com.kin.athena.service.utils.manager.VpnManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import com.kin.athena.core.utils.extensions.startActivityOrToast

@SuppressLint("CoroutineCreationDuringComposition")
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    onLogsClicked: () -> Unit,
    homeViewModel: HomeViewModel,
    settingsViewModel: SettingsViewModel,
    onSettingsClicked: () -> Unit,
    onApplicationClicked: (String) -> Unit,
) {
    val sheetState = rememberModalBottomSheetState()
    val disableState = rememberModalBottomSheetState()
    val hostsState = rememberModalBottomSheetState()
    val scope = rememberCoroutineScope()
    val isFirewallManager = homeViewModel.firewallManager.rulesLoaded.collectAsState()
    val shizukuState = homeViewModel.shizukuController.state.collectAsState()
    val rootAccess = homeViewModel.rootAccess.collectAsState()
    val rootMessage = homeViewModel.rootFirewall.message.collectAsState()
    val rootNotBlockable = homeViewModel.rootFirewall.notBlockable.collectAsState()
    val isShizukuMode = settingsViewModel.settings.value.useShizukuMode == true
    val isRootMode = settingsViewModel.settings.value.useRootMode == true
    val context = LocalContext.current
    
    // Track security icon position for onboarding
    var securityIconPosition by remember { mutableStateOf(Offset.Zero) }

    // Refresh visible applications when returning to HomeScreen and close menu when navigating away
    androidx.compose.runtime.DisposableEffect(Unit) {
        onDispose {
            // When navigating away, close the menu and mark that we should refresh on return
            homeViewModel.updateMenuStatus(false)
        }
    }

    androidx.lifecycle.compose.LocalLifecycleOwner.current.lifecycle.let { lifecycle ->
        androidx.compose.runtime.DisposableEffect(lifecycle) {
            val observer = androidx.lifecycle.LifecycleEventObserver { _, event ->
                if (event == androidx.lifecycle.Lifecycle.Event.ON_RESUME) {
                    homeViewModel.refreshVisibleApplications()
                    // Another app may have changed the rules meanwhile
                    if (settingsViewModel.settings.value.useRootMode == true) homeViewModel.rootFirewall.check()
                }
            }
            lifecycle.addObserver(observer)
            onDispose {
                lifecycle.removeObserver(observer)
            }
        }
    }

    val firewallColor = getFirewallColor(isFirewallManager.value)

    fun onMenuClosed() {
        scope.launch {
            sheetState.hide()
        }.invokeOnCompletion {
            if (!sheetState.isVisible) {
                homeViewModel.updateMenuStatus(false)
            }
        }
    }

    settingsViewModel.settings.value.logs.let {
        if (homeViewModel.menuStatus.value) {
            BottomMenu(
                sheetState = sheetState,
                onSettingsClicked = onSettingsClicked,
                onLogsClicked = onLogsClicked,
                onExit = { onMenuClosed() }
            )
        }
    }

    MaterialScaffold(
        topBar = {
            SearchBar(
                showStartInfo = false,
                query = homeViewModel.searchQuery.value,
                onQueryChange = { homeViewModel.updateSearchQuery(it) },
                onClearClick = { homeViewModel.clearSearchQuery() },
                button = {
                    if (settingsViewModel.settings.value.logs) {
                        MaterialButton(
                            imageVector = Icons.Rounded.MoreVert,
                            contentDescription = stringResource(R.string.common_more_options),
                        ) {
                            if (homeViewModel.menuStatus.value) {
                                onMenuClosed()
                            } else {
                                homeViewModel.updateMenuStatus(true)
                            }
                        }
                    } else {
                        MaterialButton(
                            imageVector = Icons.Rounded.Settings,
                            contentDescription = stringResource(R.string.common_settings),
                        ) {
                            onSettingsClicked()
                        }
                    }
                },
                onFirewallClicked = {
                    settingsViewModel.update(settingsViewModel.settings.value.copy(dontShowHelp = true))
                    // Shizuku and root mode: anything but OFF can hold blocks in the kernel (applying, stopping)
                    val isOn = if (isShizukuMode || isRootMode) isFirewallManager.value.name() != FirewallStatus.OFFLINE.name() else isFirewallManager.value == FirewallStatus.ONLINE
                    if (isOn) {
                        homeViewModel.setFirewallClicked(true)
                    } else {
                        handleFirewallClick(homeViewModel, context, settingsViewModel, isFirewallManager.value)
                    }
                },
                firewallColor = firewallColor,
                firewallState = stringResource(
                    when (isFirewallManager.value) {
                        FirewallStatus.ONLINE -> R.string.home_firewall_state_on
                        is FirewallStatus.LOADING -> R.string.home_firewall_state_starting
                        else -> R.string.home_firewall_state_off
                    }
                ),
                onFirewallIconPositioned = { position ->
                    securityIconPosition = position
                }
            )
        },
        content = {
            if (settingsViewModel.settings.value.useRootMode != true) {
                LaunchedEffect(Unit) { homeViewModel.checkOldHostsFile() }
                if (homeViewModel.oldHostsFile.value) {
                    fun onClick() {
                        scope.launch {
                            hostsState.hide()
                        }.invokeOnCompletion {
                            homeViewModel.setOldHostsFile(false)
                        }
                    }
                    PermissionModal(
                        permissionName = stringResource(id = R.string.home_restore_hosts),
                        permissionDescription = stringResource(id = R.string.home_restore_hosts_desc),
                        permissionRequest = stringResource(id = R.string.common_restore),
                        onDismiss = {
                            onClick()
                        },
                        onPermissionRequest = {
                            homeViewModel.restoreHosts()
                            onClick()
                        },
                        sheetState = hostsState,
                        permissionAlternative = stringResource(id = R.string.common_cancel),
                        onPermissionAlternativeRequest = {
                            onClick()
                        }
                    )
                }
            }

            if (homeViewModel.firewallClicked.value) {
                fun onClick() {
                    scope.launch {
                        disableState.hide()
                    }.invokeOnCompletion {
                        homeViewModel.setFirewallClicked(false)
                    }
                }
                if (settingsViewModel.settings.value.showDialog) {
                    PermissionModal(
                        permissionName = stringResource(id = R.string.home_firewall_disable),
                        permissionDescription = stringResource(id = R.string.home_firewall_permission_desc),
                        permissionRequest = stringResource(id = R.string.common_disable),
                        onDismiss = {
                            onClick()
                        },
                        onPermissionRequest =  {
                            handleFirewallClick(homeViewModel, context, settingsViewModel, isFirewallManager.value)
                            onClick()
                        },
                        sheetState = disableState,
                        permissionAlternative = stringResource(id = R.string.common_cancel),
                        onPermissionAlternativeRequest = {
                            onClick()
                        }
                    )
                } else {
                    handleFirewallClick(homeViewModel, context, settingsViewModel, isFirewallManager.value)
                    homeViewModel.setFirewallClicked(false)
                }
            }

            if (isShizukuMode) {
                Column(modifier = Modifier.fillMaxSize()) {
                    ShizukuStatusLine(
                        state = shizukuState.value,
                        onRetry = { homeViewModel.shizukuController.requestReconcile("retry") },
                        onRequestPermission = { homeViewModel.shizukuController.requestPermission() }
                    )
                    Box(modifier = Modifier.weight(1f)) {
                        HomeScreenContent(settingsViewModel, homeViewModel, context, onApplicationClicked)
                    }
                }
            } else if (isRootMode) {
                Column(modifier = Modifier.fillMaxSize()) {
                    RootStatusLine(rootMessage.value ?: rootAccess.value.message(), rootNotBlockable.value) {
                        if (rootMessage.value == R.string.home_root_always_on) {
                            context.startActivityOrToast(Intent(android.provider.Settings.ACTION_VPN_SETTINGS))
                        } else {
                            homeViewModel.retryRoot()
                        }
                    }
                    Box(modifier = Modifier.weight(1f)) {
                        HomeScreenContent(settingsViewModel, homeViewModel, context, onApplicationClicked)
                    }
                }
            } else {
                HomeScreenContent(settingsViewModel, homeViewModel, context, onApplicationClicked)
            }
        }
    )

    // Progress dialog overlay - appears on top of everything (but not in Shizuku or root mode, which apply in a moment)
    if (isFirewallManager.value.name() == FirewallStatus.LOADING().name() && !isShizukuMode && !isRootMode) {
        MaterialYouProgressDialog(
            progress = isFirewallManager.value.getRulesLoaded(),
            onDismiss = { /* Cannot dismiss during loading */ }
        )
    }

    // Onboarding overlay for first-time users - show regardless of firewall status
    val showOnboarding = settingsViewModel.settings.value.isFirstTimeRunning
    LaunchedEffect(showOnboarding) { homeViewModel.setListCovered(showOnboarding) }
    if (showOnboarding) {
        OnboardingOverlay(
            targetIconPosition = securityIconPosition,
            onDismiss = {
                settingsViewModel.update(
                    settingsViewModel.settings.value.copy(isFirstTimeRunning = false)
                )
            },
            onFirewallClick = {
                settingsViewModel.update(settingsViewModel.settings.value.copy(dontShowHelp = true))
                handleFirewallClick(homeViewModel, context, settingsViewModel, isFirewallManager.value)
            }
        )
    }

    HandleComprehensivePermissions(homeViewModel, context, settingsViewModel, isFirewallManager.value)
}

@Composable
private fun HomeScreenContent(
    settingsViewModel: SettingsViewModel,
    homeViewModel: HomeViewModel,
    context: Context,
    onApplicationClicked: (String) -> Unit,
) {
    val applicationState = homeViewModel.applicationState.value
    val searchQuery = homeViewModel.searchQuery.value

    // The window's first frame has the app bar only and the list follows in the next one: a first frame with the whole
    // list can take so long on a slow phone that Android shows the window empty (black) until it is drawn
    val view = LocalView.current
    if (!homeViewModel.windowDrawn.value) {
        DisposableEffect(view) {
            val observer = view.viewTreeObserver
            val listener = ViewTreeObserver.OnDrawListener { view.post { homeViewModel.setWindowDrawn() } }
            observer.addOnDrawListener(listener)
            onDispose { if (observer.isAlive) observer.removeOnDrawListener(listener) }
        }
    }

    when (applicationState) {
        // Only until the stored list is read, behind the splash screen
        is ApplicationListState.Loading -> Unit

        // First start: the app bar only, until the first scan has the rows of the list
        is ApplicationListState.FirstScan -> Unit

        is ApplicationListState.Error -> {
            Box(modifier = Modifier.fillMaxSize().padding(24.dp).reportListDrawn(homeViewModel), contentAlignment = Alignment.Center) {
                MaterialText(
                    title = stringResource(id = R.string.home_apps_load_failed),
                    center = true
                )
            }
        }

        is ApplicationListState.Success -> {
            if (!homeViewModel.windowDrawn.value) {
                Unit
            } else if (applicationState.applications.isEmpty() && searchQuery.isEmpty() && !applicationState.isRefreshing) {
                // Never an empty area without a word: the filters hide every app
                Box(modifier = Modifier.fillMaxSize().padding(24.dp).reportListDrawn(homeViewModel), contentAlignment = Alignment.Center) {
                    MaterialText(
                        title = stringResource(id = R.string.home_apps_none_shown),
                        center = true
                    )
                }
            } else {
                ProfessionalApplicationList(
                    applications = applicationState.applications,
                    isFirstFill = applicationState.isFirstFill,
                    viewModel = homeViewModel,
                    settingsViewModel = settingsViewModel,
                    onApplicationClicked = onApplicationClicked
                )
            }
        }
    }
}

/**
 * Tells [homeViewModel] once this element has been drawn, after that frame: the splash screen then goes away over a
 * list that is already on screen.
 */
@Composable
private fun Modifier.reportListDrawn(homeViewModel: HomeViewModel): Modifier {
    val view = LocalView.current
    val reported = remember { booleanArrayOf(false) }
    return drawWithContent {
        drawContent()
        if (!reported[0]) {
            reported[0] = true
            view.post { homeViewModel.setListDrawn() }
        }
    }
}

/** Whether a finger is on the list, and when the last one left it. Main thread only. */
@Stable
private class ListTouch {
    var pressed by mutableStateOf(false)
    var releasedAt = 0L
}

/** Records in [touch] when fingers go down on and leave this element, without consuming anything. */
private fun Modifier.trackTouches(touch: ListTouch): Modifier = pointerInput(touch) {
    awaitEachGesture {
        awaitFirstDown(requireUnconsumed = false, pass = PointerEventPass.Initial)
        touch.pressed = true
        try {
            do {
                val event = awaitPointerEvent(PointerEventPass.Initial)
            } while (event.changes.any { it.pressed })
        } finally {
            touch.pressed = false
            touch.releasedAt = SystemClock.uptimeMillis()
        }
    }
}

private fun List<Application>.sameRowsAs(other: List<Application>): Boolean =
    size == other.size && indices.all { this[it].packageID == other[it].packageID }

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ProfessionalApplicationList(
    applications: List<Application>,
    isFirstFill: Boolean,
    viewModel: HomeViewModel,
    settingsViewModel: SettingsViewModel,
    onApplicationClicked: (String) -> Unit
) {
    val lazyListState = rememberLazyListState(
        initialFirstVisibleItemIndex = viewModel.savedScrollIndex.value,
        initialFirstVisibleItemScrollOffset = viewModel.savedScrollOffset.value
    )

    // Save scroll position when scrolling
    LaunchedEffect(lazyListState) {
        snapshotFlow {
            lazyListState.firstVisibleItemIndex to lazyListState.firstVisibleItemScrollOffset
        }.collect { (index, offset) ->
            viewModel.saveScrollPosition(index, offset)
        }
    }

    // The rows on screen. Changes to a row show at once; rows added, removed or moved wait until no finger is on the
    // list and for LIST_TOUCH_QUIET_MS after, so a tap never lands on a row that moved in under it
    val touch = remember { ListTouch() }
    var shown by remember { mutableStateOf(applications) }
    val rows = if (applications.sameRowsAs(shown)) applications else {
        val latest = applications.associateBy { it.packageID }
        shown.map { latest[it.packageID] ?: it }
    }
    val incoming by rememberUpdatedState(applications)
    LaunchedEffect(lazyListState) {
        snapshotFlow { incoming }.collectLatest { next ->
            if (next.sameRowsAs(shown)) {
                shown = next
                return@collectLatest
            }
            while (true) {
                snapshotFlow { touch.pressed || lazyListState.isScrollInProgress }.first { !it }
                val quiet = LIST_TOUCH_QUIET_MS - (SystemClock.uptimeMillis() - touch.releasedAt)
                if (quiet <= 0) break
                delay(quiet)
            }
            // At the top, rows added above the first row are shown instead of being kept above it
            val atTop = lazyListState.firstVisibleItemIndex == 0 && lazyListState.firstVisibleItemScrollOffset == 0
            shown = next
            if (atTop) lazyListState.requestScrollToItem(0)
        }
    }

    // While the first scan fills the list, rows only fade in: many rows sliding at once make every toggle a moving
    // target. Also for the update that ends the fill
    val fillEnded = remember { booleanArrayOf(isFirstFill) }
    val calmPlacement = isFirstFill || fillEnded[0]
    SideEffect { fillEnded[0] = isFirstFill }

    // Icons are drawn at the size they are shown at. Each row loads its own; the rows below the screen load ahead, keyed
    // by the ids, not the size: a merge can add one app and remove another. Again after the cache was cleared
    val useDynamicIcons = settingsViewModel.settings.value.useDynamicIcons
    val iconRequest = rememberIconRequest(
        size = 38.dp - if (useDynamicIcons) 6.dp else 0.dp,
        useDynamicIcon = useDynamicIcons,
        // Dark symbols in the light theme, light ones in the dark theme: the colour of the app names
        tintColor = MaterialTheme.colorScheme.onSurface
    )
    val applicationIds = remember(rows) { rows.map { it.packageID } }
    val iconsCleared by viewModel.iconCache.cleared.collectAsState()
    LaunchedEffect(applicationIds, iconRequest, iconsCleared) {
        if (rows.isNotEmpty()) {
            // Small delay to debounce rapid size changes during pagination
            kotlinx.coroutines.delay(50)
            viewModel.prefetchIcons(rows, iconRequest)
        }
    }

    LazyColumn(
        state = lazyListState,
        modifier = Modifier
            .padding(horizontal = 12.dp)
            .clip(RoundedCornerShape(18.dp, 18.dp, 0.dp, 0.dp))
            .trackTouches(touch)
            .reportListDrawn(viewModel),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        itemsIndexed(
            items = rows,
            key = { _, application -> application.packageID },
            contentType = { _, _ -> "application_item" }
        ) { index, application ->
            val icon = rememberAppIcon(viewModel.iconCache, application, iconRequest)

            val shape = when {
                rows.size == 1 -> RoundedCornerShape(26.dp)
                index == 0 -> RoundedCornerShape(topStart = 26.dp, topEnd = 26.dp)
                index == rows.lastIndex -> RoundedCornerShape(bottomStart = 26.dp, bottomEnd = 26.dp)
                else -> RoundedCornerShape(0.dp)
            }

            // Drawn before its icon has loaded; a row whose icon cannot load (the app is not installed) is hidden
            if (icon != AppIcon.Missing) {
                Column(
                    modifier = Modifier
                        .animateItem(
                            fadeInSpec = tween(LIST_FADE_IN_MS),
                            fadeOutSpec = null,
                            placementSpec = if (calmPlacement) null else spring(
                                dampingRatio = Spring.DampingRatioNoBouncy,
                                stiffness = Spring.StiffnessMediumLow
                            )
                        )
                        // The last row leaves its gap out, so its rounded bottom is not cut off in the empty gap
                        .then(if (index == rows.lastIndex) Modifier.settingsGroup(shape) else Modifier.clip(shape))
                ) {
                    ProfessionalApplicationItem(
                        application = application,
                        displayName = application.displayName.ifEmpty { application.packageID },
                        description = application.packageID,
                        icon = icon.rememberImage(),
                        settingsViewModel = settingsViewModel,
                        viewModel = viewModel,
                        onApplicationClicked = onApplicationClicked
                    )
                }
            }
        }
    }
}

private const val LIST_TOUCH_QUIET_MS = 500L
private const val LIST_FADE_IN_MS = 150


@Composable
private fun ProfessionalApplicationItem(
    application: Application,
    displayName: String,
    description: String,
    icon: ImageBitmap?,
    settingsViewModel: SettingsViewModel,
    viewModel: HomeViewModel,
    onApplicationClicked: (String) -> Unit
) {
    Box(
        modifier = Modifier.alpha(if (application.bypassVpn) 0.5f else 1f)
    ) {
        CustomSettingsBox(
            title = displayName,
            description = description,
            icon = icon?.let { IconType.BitmapIcon(it) },
            actionType = SettingType.CUSTOM,
            circleWrapperColor = if (MaterialTheme.colorScheme.isLight) MaterialTheme.colorScheme.background else MaterialTheme.colorScheme.surfaceContainerHigh,
            circleWrapperSize = if (settingsViewModel.settings.value.useDynamicIcons) 6.dp else 0.dp,
            customButton = {
                AccessControlButtons(
                    packageEntity = application,
                    viewModel = viewModel,
                    settingsViewModel = settingsViewModel
                )
            },
            customAction = { onApplicationClicked(application.packageID) },
            usesGMS = application.usesGooglePlayServices,
            onLongClick = { viewModel.togglePinned(application) },
            isPinned = application.isPinned
        )
    }
}

@Composable
private fun AccessControlButtons(
    packageEntity: Application,
    viewModel: HomeViewModel,
    settingsViewModel: SettingsViewModel
) {
    var wifiAccess by remember(packageEntity.packageID, packageEntity.internetAccess) {
        mutableStateOf(packageEntity.internetAccess)
    }
    var cellularAccess by remember(packageEntity.packageID, packageEntity.cellularAccess) {
        mutableStateOf(packageEntity.cellularAccess)
    }

    // Check if app is bypassing VPN
    val isBypassed = packageEntity.bypassVpn
    val isShizukuMode = settingsViewModel.settings.value.useShizukuMode == true

    if (isBypassed) {
        // Show only VPN bypass icon for bypassed apps
        Icon(
            imageVector = Icons.Rounded.VpnLock,
            contentDescription = stringResource(R.string.home_bypassed),
            tint = if (MaterialTheme.colorScheme.isLight) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.tertiary,
            modifier = Modifier
                .padding(horizontal = 12.dp)
                .size(24.dp)
        )
    } else {
        // Show normal wifi/cellular controls
        val wifiState = stringResource(if (wifiAccess) R.string.network_allowed else R.string.network_blocked)
        val cellularState = stringResource(if (cellularAccess) R.string.network_allowed else R.string.network_blocked)
        // Shizuku mode blocks mobile data through Android's metered networks, hotspots included
        val cellularLabel = stringResource(if (isShizukuMode) R.string.network_cellular_shizuku_desc else R.string.network_cellular)
        val wifiLabel = stringResource(R.string.network_wifi)
        Row {
            IconButton(
                onClick = {
                    wifiAccess = !wifiAccess
                    viewModel.updatePackage(packageEntity.copy(internetAccess = wifiAccess), updateUI = true)
                },
                modifier = Modifier.semantics { stateDescription = wifiState }
            ) {
                // Animates between allowed and blocked: the parts fade one by one while a slash draws across
                AnimatedNetworkIcon(
                    kind = NetworkKind.WIFI,
                    allowed = wifiAccess,
                    tint = getAccessControlTint(true),
                    modifier = Modifier
                        .padding(horizontal = 6.dp)
                        .semantics { contentDescription = wifiLabel }
                )
            }

            IconButton(
                onClick = {
                    cellularAccess = !cellularAccess
                    viewModel.updatePackage(packageEntity.copy(cellularAccess = cellularAccess), updateUI = true)
                },
                modifier = Modifier.semantics { stateDescription = cellularState }
            ) {
                AnimatedNetworkIcon(
                    kind = NetworkKind.CELLULAR,
                    allowed = cellularAccess,
                    tint = getAccessControlTint(true),
                    modifier = Modifier.semantics { contentDescription = cellularLabel }
                )
            }
        }
    }
}

@Composable
private fun getFirewallColor(isFirewallActive: FirewallStatus?): Color {
    return when (isFirewallActive) {
        null -> MaterialTheme.colorScheme.outline
        // The same colour as the themed app icons
        FirewallStatus.ONLINE -> MaterialTheme.colorScheme.primary
        FirewallStatus.OFFLINE -> MaterialTheme.colorScheme.error
        else -> if (MaterialTheme.colorScheme.isLight) MaterialTheme.colorScheme.outline else MaterialTheme.colorScheme.tertiary
    }
}

private fun handleFirewallClick(homeViewModel: HomeViewModel, context: Context, settingsViewModel: SettingsViewModel, isFirewallManager: FirewallStatus) {
    val isEnabling = isFirewallManager != FirewallStatus.ONLINE
    val settings = settingsViewModel.settings.value
    
    when {
        settings.useShizukuMode == true -> {
            // Shizuku mode - start firewall instantly. Only OFF starts: the other states can hold blocks in the
            // kernel (applying, Shizuku away, stopping), and a tap must be able to turn them off
            if (isFirewallManager.name() == FirewallStatus.OFFLINE.name()) {
                if (homeViewModel.shizukuController.state.value == ShizukuState.NeedsPermission) {
                    homeViewModel.shizukuController.requestPermission()
                }
                homeViewModel.updateFirewallStatus(FirewallStatus.ONLINE, FirewallMode.SHIZUKU)
            } else {
                homeViewModel.updateFirewallStatus(FirewallStatus.OFFLINE, FirewallMode.SHIZUKU)
            }
        }
        settings.useRootMode == true -> {
            CoroutineScope(Dispatchers.IO).launch {
                // Turning off never waits for a grant; a refused grant shows under the search bar
                if (isFirewallManager.not().name() == FirewallStatus.OFFLINE.name()) {
                    homeViewModel.updateFirewallStatus(FirewallStatus.OFFLINE, FirewallMode.ROOT)
                } else if (isRootGranted()) {
                    // Ad blocking problems show on the DNS screen and never stop the firewall
                    homeViewModel.updateFirewallStatus(isFirewallManager.not(), FirewallMode.ROOT)
                }
            }
        }
        settings.useRootMode == false -> {
            if (isEnabling) {
                homeViewModel.updateVpnPermissionStatus(true)
            } else {
                homeViewModel.updateFirewallStatus(FirewallStatus.OFFLINE, FirewallMode.VPN)
            }
        }
        settings.useRootMode == null -> {
            if (VpnManager.permissionChecker(context)) {
                homeViewModel.updateFirewallStatus(isFirewallManager.not(), FirewallMode.VPN)
            } else {
                homeViewModel.updateVpnPermissionStatus(true)
            }
        }
    }
}

@Composable
private fun getAccessControlTint(isAccessEnabled: Boolean): Color {
    // Blocked is the allowed colour at Material's "disabled" opacity: dimmer than allowed at every theme and system
    // contrast level (outlineVariant grows almost as bright as onSurface with Android's high contrast)
    val base = if (MaterialTheme.colorScheme.isLight) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface
    return if (isAccessEnabled) base else base.copy(alpha = 0.38f)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HandleComprehensivePermissions(homeViewModel: HomeViewModel, context: Context, settingsViewModel: SettingsViewModel, isFirewallManager: FirewallStatus) {
    val comprehensiveSheetState = rememberModalBottomSheetState()
    val scope = rememberCoroutineScope()
    val settings = settingsViewModel.settings.value

    var askedByPermissionModal by remember { mutableStateOf(false) }
    val localNetworkLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    LaunchedEffect(isFirewallManager, settings.useRootMode, settings.useShizukuMode) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN &&
            !askedByPermissionModal &&
            isFirewallManager == FirewallStatus.ONLINE &&
            settings.useRootMode != true &&
            settings.useShizukuMode != true &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED
        ) {
            localNetworkLauncher.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
        }
    }

    if (homeViewModel.vpnPermissionRequested.value && isFirewallManager != FirewallStatus.ONLINE) {
        ComprehensivePermissionModal(
            context = context,
            sheetState = comprehensiveSheetState,
            onPermissionsComplete = { useVpn, useShizuku ->
                askedByPermissionModal = true
                // The ad lists come with the first setup in VPN mode, once (DNS blocking needs VPN mode)
                val offerAdLists = useVpn == true && !settingsViewModel.settings.value.defaultAdListsOffered
                // Update settings based on selected method
                settingsViewModel.update(
                    settingsViewModel.settings.value.copy(
                        useRootMode = if (useVpn == true) null else if (useShizuku == true) null else true,
                        // Null when not chosen, like useRootMode: Behavior reads null as "not this mode"
                        useShizukuMode = if (useShizuku == true) true else null,
                        isFirstTimeRunning = false,
                        defaultAdListsOffered = settingsViewModel.settings.value.defaultAdListsOffered || offerAdLists
                    )
                )
                if (offerAdLists) homeViewModel.addDefaultAdLists()
                
                // Start the firewall with the appropriate mode
                val mode = when {
                    useVpn == true -> FirewallMode.VPN
                    useShizuku == true -> FirewallMode.SHIZUKU
                    else -> FirewallMode.ROOT
                }
                homeViewModel.updateFirewallStatus(FirewallStatus.ONLINE, mode)
                
                // Reset permission state
                homeViewModel.updateVpnPermissionStatus(false)
                
                // Hide the modal
                scope.launch { comprehensiveSheetState.hide() }
            },
            onDismiss = {
                homeViewModel.updateVpnPermissionStatus(false)
                scope.launch { comprehensiveSheetState.hide() }
            }
        )
        
        // Auto-show the modal when permission is requested
        LaunchedEffect(homeViewModel.vpnPermissionRequested.value) {
            if (homeViewModel.vpnPermissionRequested.value) {
                comprehensiveSheetState.show()
            }
        }
    }
}

@Composable
private fun MaterialYouProgressDialog(
    progress: Float,
    onDismiss: () -> Unit
) {
    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.scrim.copy(alpha = 0.6f)
    ) {
        Box(
            modifier = Modifier.fillMaxSize(),
            contentAlignment = Alignment.Center
        ) {
            Card(
                modifier = Modifier
                    .fillMaxWidth(0.85f)
                    .padding(24.dp),
                shape = RoundedCornerShape(28.dp)
            ) {
                Column(
                    modifier = Modifier
                        .padding(32.dp)
                        .fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(24.dp)
                ) {
                    // Header with icon
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Security,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(32.dp)
                        )
                        Text(
                            text = stringResource(R.string.home_applying_rules),
                            style = MaterialTheme.typography.headlineSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.SemiBold
                        )
                    }

                    // Progress information
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        // Circular progress with percentage
                        Box(
                            contentAlignment = Alignment.Center
                        ) {
                            CircularProgressIndicator(
                                progress = { progress },
                                modifier = Modifier.size(80.dp),
                                color = MaterialTheme.colorScheme.primary,
                                strokeWidth = 6.dp,
                                trackColor = MaterialTheme.colorScheme.surfaceVariant
                            )
                            Text(
                                text = "${(progress * 100).toInt()}%",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        // Progress stages text
                        Text(
                            text = getProgressStageText(progress),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center
                        )
                    }

                    // Warning section
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.1f)
                        )
                    ) {
                        Row(
                            modifier = Modifier.padding(16.dp),
                            verticalAlignment = Alignment.Top,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Warning,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(20.dp)
                            )
                            Column {
                                Text(
                                    text = stringResource(R.string.home_warning_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.error,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = stringResource(R.string.home_setup_warning),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    lineHeight = 20.sp
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun getProgressStageText(progress: Float): String {
    val currentCommand = (progress * 685).toInt() // Approximate total commands based on your logs
    val totalCommands = 685
    
    return when {
        progress < 0.01f -> stringResource(R.string.home_preparing_commands)
        progress < 1.0f -> stringResource(R.string.home_executing_commands, currentCommand, totalCommands)
        else -> stringResource(R.string.home_rules_applied)
    }
}


@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun CustomSettingsBox(
    title: String,
    description: String,
    // Null while the icon loads: a placeholder of the same size
    icon: IconType?,
    actionType: SettingType,
    circleWrapperColor: Color,
    circleWrapperSize: androidx.compose.ui.unit.Dp,
    customButton: @Composable () -> Unit,
    customAction: () -> Unit,
    usesGMS: Boolean,
    onLongClick: (() -> Unit)? = null,
    isPinned: Boolean = false
) {
    val context = LocalContext.current
    var showCustomAction by remember { mutableStateOf(false) }

    androidx.compose.foundation.layout.Box(
        modifier = Modifier
            .padding(bottom = dimensionResource(id = R.dimen.card_padding_bottom))
            .clip(RoundedCornerShape(6.dp))
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .then(
                if (onLongClick != null) {
                    Modifier.combinedClickable(
                        onClick = { customAction() },
                        // Spoken with the long press, so a screen reader can pin and unpin from the list too
                        onLongClickLabel = stringResource(if (isPinned) R.string.home_unpin else R.string.details_pin),
                        onLongClick = onLongClick
                    )
                } else {
                    Modifier.clickable { customAction() }
                }
            )
    ) {
        androidx.compose.foundation.layout.Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .padding(
                    horizontal = dimensionResource(id = R.dimen.card_padding_horizontal),
                    vertical = 12.dp
                )
                .fillMaxWidth()
        ) {
            androidx.compose.foundation.layout.Row(
                Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.Start
            ) {
                Box {
                    when (icon) {
                        is IconType.BitmapIcon -> {
                            CircleWrapper(
                                size = circleWrapperSize,
                                color = circleWrapperColor
                            ) {
                                Image(
                                    bitmap = icon.bitmap,
                                    contentDescription = null,
                                    modifier = Modifier
                                        .height(38.dp - circleWrapperSize)
                                        .width(38.dp - circleWrapperSize)
                                )
                            }
                        }
                        is IconType.VectorIcon -> {
                            CircleWrapper(
                                size = 12.dp,
                                color = circleWrapperColor
                            ) {
                                Icon(
                                    imageVector = icon.imageVector,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                        null -> {
                            Box(
                                modifier = Modifier
                                    .size(38.dp)
                                    .background(MaterialTheme.colorScheme.surfaceContainerHigh, CircleShape)
                            )
                        }
                    }

                    // Pinned indicator - Material 3 filled pin icon at bottom right
                    if (isPinned) {
                        Box(
                            modifier = Modifier
                                .align(Alignment.BottomEnd)
                                .offset(y = 4.dp) // Move down for better positioning
                                .size(16.dp)
                                .background(
                                    MaterialTheme.colorScheme.surfaceContainerLow,
                                    shape = androidx.compose.foundation.shape.CircleShape
                                )
                                .padding(2.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Filled.PushPin,
                                contentDescription = stringResource(R.string.home_pinned),
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(12.dp)
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.width(10.dp))
                
                if (usesGMS) {
                    Column {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.titleMedium.copy(fontSize = 14.sp),
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(bottom = 3.dp)
                        )
                        Text(
                            text = description.substringBefore('\n'),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(bottom = 3.dp),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            autoSize = TextAutoSize.StepBased(minFontSize = 8.sp, maxFontSize = 11.sp, stepSize = 0.5.sp)
                        )
                        Text(
                            text = stringResource(R.string.home_gms_warning),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 9.sp),
                            color = MaterialTheme.colorScheme.outline,
                            modifier = Modifier.padding(bottom = 3.dp)
                        )
                    }
                } else {
                    MaterialText(
                        title = title,
                        description = description,
                        descriptionOneLine = true
                    )
                }
            }
            customButton()
        }
    }
}

