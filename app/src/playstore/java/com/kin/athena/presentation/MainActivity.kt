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

package com.kin.athena.presentation

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.view.KeyEvent
import android.view.ViewTreeObserver
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.core.splashscreen.SplashScreenViewProvider
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.navigation.NavController
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import com.kin.athena.core.logging.Logger
import com.kin.athena.data.service.billing.BillingProvider
import com.kin.athena.domain.manager.AppLockManager
import com.kin.athena.presentation.theme.EasyWallTheme
import com.kin.athena.presentation.navigation.AppNavHost
import com.kin.athena.presentation.navigation.routes.HomeRoutes
import com.kin.athena.presentation.navigation.routes.SettingRoutes
import com.kin.athena.presentation.screens.home.viewModel.ApplicationListState
import com.kin.athena.presentation.screens.home.viewModel.HomeViewModel
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabaseUpdateWorker
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.Configuration
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import com.kin.athena.service.utils.manager.NetworkSpeedManager
import com.kin.athena.exitIfRestrictedBackup
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject


var config = Configuration.load()

@AndroidEntryPoint
class MainActivity : AppCompatActivity() {
    private val settings: SettingsViewModel by viewModels()
    private lateinit var navController: NavHostController
    
    @Inject
    lateinit var billingProvider: BillingProvider

    @Inject
    lateinit var appLock: AppLockManager

    // The first screen of this activity, and whether the screens saved before it was re-created are dropped
    private lateinit var startRoute: String
    private var dropSavedScreens = false

    // The splash screen while it covers the app, and whether it is gone or may go; main thread only
    private var splashView: SplashScreenViewProvider? = null
    private var splashDone = false
    private var listReady = false
    private val splashHandler = Handler(Looper.getMainLooper())
    private val removeSplashLate = Runnable { removeSplash(by = "cap") }

    // Main thread only: set by the first frame the window draws (see dispatchKeyEvent)
    private var firstFrameDrawn = false

    override fun onCreate(savedInstanceState: Bundle?) {
        // A full backup runs the process with the base Application: Hilt would crash in super.onCreate()
        if (exitIfRestrictedBackup()) return
        val splashScreen = installSplashScreen()
        super.onCreate(savedInstanceState)
        // A new start asks for the app lock again. A re-creation keeps the lock state of the process: a rotation stays
        // unlocked, and a process Android started again after killing the app in the background is locked
        if (savedInstanceState == null) appLock.onAppOpened()
        val locked = appLock.isLocked(settings.settings.value)
        startRoute = if (locked) SettingRoutes.LockScreen.createRoute(null) else HomeRoutes.Home.route
        // While locked, the screens saved before the re-creation are not shown again, the lock screen is
        dropSavedScreens = locked && savedInstanceState != null
        // Before Android 12 the splash screen is the activity's theme, held as before until the list's data is read
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            val holdUntil = SystemClock.uptimeMillis() + SPLASH_HOLD_MAX_MILLIS
            splashScreen.setKeepOnScreenCondition { !listReady && SystemClock.uptimeMillis() < holdUntil }
        }
        // The window draws and takes input from its first frame; the splash screen stays over it as a view until the app
        // list has been drawn underneath, see removeSplash()
        splashScreen.setOnExitAnimationListener { provider ->
            splashView = provider
            // Taps meant for rows nobody can see yet do nothing
            provider.view.isClickable = true
            val listShown = startRoute == HomeRoutes.Home.route
            if (splashDone || !listShown) {
                removeSplash(by = if (splashDone) "list" else "route")
            } else {
                splashHandler.postDelayed(removeSplashLate, SPLASH_OVERLAY_MAX_MILLIS)
            }
        }
        window.decorView.viewTreeObserver.addOnDrawListener(object : ViewTreeObserver.OnDrawListener {
            override fun onDraw() {
                if (firstFrameDrawn) return
                firstFrameDrawn = true
                // A draw listener cannot remove itself while the window is drawing
                window.decorView.post { window.decorView.viewTreeObserver.removeOnDrawListener(this) }
            }
        })
        enableEdgeToEdge()
        // Once per opening of the app, not on every re-creation such as a rotation
        if (savedInstanceState == null) {
            RuleDatabaseUpdateWorker.enqueueRefresh(this)
        }
        setupUI()
    }

    // A light or dark change (the system's, or the app's night mode set by EasyWallTheme) does not re-create the activity
    // (configChanges="uiMode"): Compose follows it, the system bars' style is chosen again here
    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        enableEdgeToEdge()
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        // While the splash screen holds the first frame, Compose recomposes but lays out only when it draws, so a
        // text field would handle a key against the layout of its old text and throw. Older Android versions send keys
        // to a window that has not drawn yet (newer ones wait for its first frame), so drop them; Back still works.
        if (!firstFrameDrawn && event.keyCode != KeyEvent.KEYCODE_BACK) return true
        return super.dispatchKeyEvent(event)
    }

    // Every activity the app starts comes here: startActivity, the result and permission launchers' activities, billing
    @Deprecated("Deprecated in Java")
    override fun startActivityForResult(intent: Intent, requestCode: Int, options: Bundle?) {
        appLock.onStartingActivity()
        try {
            super.startActivityForResult(intent, requestCode, options)
        } catch (e: RuntimeException) {
            appLock.onActivityStartFailed()
            throw e
        }
    }

    override fun onStart() {
        super.onStart()
        showLockIfLocked()
    }

    override fun onResume() {
        super.onResume()
        appLock.onResume()
        // Purchases completed or not acknowledged while Athena was away; the first start checks from the UI
        if (::navController.isInitialized) checkPlayPurchases(settings)
    }

    override fun onPause() {
        super.onPause()
        appLock.onPause()
    }

    // While the app is locked, the lock screen is the only screen on the back stack. Before the UI is composed, its start
    // screen is the lock screen
    private fun showLockIfLocked() {
        if (!::navController.isInitialized || !appLock.isLocked(settings.settings.value)) return
        val current = navController.currentBackStackEntry
        val lockShown = current?.destination?.route == SettingRoutes.LockScreen.route &&
            current.arguments?.getString("type") == "null"
        if (lockShown) return
        navController.navigate(SettingRoutes.LockScreen.createRoute(null)) {
            popUpTo(navController.graph.id) { inclusive = true }
        }
    }

    /** Removes the splash screen with a short fade, once; [by] names the reason, for the log. */
    private fun removeSplash(by: String) {
        splashDone = true
        splashHandler.removeCallbacks(removeSplashLate)
        val provider = splashView ?: return
        splashView = null
        Logger.debug { "[Perf] Splash removed by=$by at ${SystemClock.uptimeMillis() - Process.getStartUptimeMillis()} ms after process start" }
        provider.view.animate()
            .alpha(0f)
            .setDuration(SPLASH_FADE_MILLIS)
            .withEndAction { provider.remove() }
            .start()
    }

    override fun onStop() {
        super.onStop()
        val screenOn = getSystemService(PowerManager::class.java)?.isInteractive != false
        // The lock screen replaces the app's screens while they are not seen, so they do not show when it comes back
        val locked = appLock.onStop(settings.settings.value, isChangingConfigurations, screenOn)
        if (locked && !isFinishing) showLockIfLocked()
        // Billing is for the UI only: the Play billing connection does not stay with a VPN that runs on in the background
        if (!isChangingConfigurations && ::billingProvider.isInitialized) billingProvider.release()
    }

    override fun onDestroy() {
        splashHandler.removeCallbacks(removeSplashLate)
        splashView?.remove()
        splashView = null
        super.onDestroy()
    }

    private fun setupUI() {
        setContent {
            navController = rememberNavController()
            remember(navController) { if (dropSavedScreens) navController.restoreState(Bundle()) }
            // Any screen but the lock screen is shown only once the lock was passed, or when there is none
            DisposableEffect(navController) {
                val listener = NavController.OnDestinationChangedListener { _, destination, _ ->
                    if (destination.route != SettingRoutes.LockScreen.route) appLock.unlock()
                }
                navController.addOnDestinationChangedListener(listener)
                onDispose { navController.removeOnDestinationChangedListener(listener) }
            }

            settings.apply {
                val homeViewModel = hiltViewModel<HomeViewModel>()

                LaunchedEffect(Unit) {
                    checkPlayPurchases(this@apply)
                }

                EasyWallTheme(this) {
                    val iconsColor = MaterialTheme.colorScheme.background

                    LaunchedEffect(homeViewModel) {
                        homeViewModel.initialize(this@apply)
                        
                        // Start network speed monitor if enabled
                        if (settings.value.networkSpeedMonitor) {
                            NetworkSpeedManager.start(this@MainActivity)
                            Logger.info("Network speed monitor started on app startup")
                        }
                    }
                    
                    // The splash screen goes once the list, or the text standing for it, has been drawn
                    LaunchedEffect(homeViewModel.listDrawn.value) {
                        if (homeViewModel.listDrawn.value) removeSplash(by = "list")
                    }
                    LaunchedEffect(homeViewModel.applicationState.value) {
                        val state = homeViewModel.applicationState.value
                        if (state is ApplicationListState.Success || state is ApplicationListState.Error) listReady = true
                    }
                    Surface(
                        color = MaterialTheme.colorScheme.background,
                        modifier = Modifier.fillMaxSize()
                    ) {
                        AppNavHost(
                            settings = this,
                            startDestination = startRoute,
                            homeViewModel = homeViewModel,
                            navController = navController
                        )
                    }
                }
            }
        }
    }

    /** Grants and acknowledges the Play purchases; an all_features purchase unlocks premium. Never locks it again. */
    private fun checkPlayPurchases(viewModel: SettingsViewModel) {
        billingProvider.getBillingInterface().checkExistingPurchases {
            if (!viewModel.settings.value.premiumUnlocked) {
                Logger.info("Restoring premium purchase from Play Store")
                viewModel.update(viewModel.settings.value.copy(premiumUnlocked = true))
            }
        }
    }

    private companion object {
        // From the window's first frame: the list follows in one or two frames, a first start's scan in about a second
        // on a slow phone. Longer, and the splash screen goes anyway
        const val SPLASH_OVERLAY_MAX_MILLIS = 2000L
        const val SPLASH_FADE_MILLIS = 150L

        // Before Android 12 only: the window gets no input focus until it draws, so never hold the first frame for long
        const val SPLASH_HOLD_MAX_MILLIS = 1000L
    }
}