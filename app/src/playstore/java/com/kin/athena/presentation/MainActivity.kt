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

import android.app.ActivityManager
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.view.KeyEvent
import android.view.ViewTreeObserver
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.core.splashscreen.SplashScreenViewProvider
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.Lifecycle
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.extensions.popUpToTop
import com.kin.athena.data.service.billing.BillingProvider
import com.kin.athena.presentation.theme.EasyWallTheme
import com.kin.athena.presentation.navigation.AppNavHost
import com.kin.athena.presentation.navigation.routes.HomeRoutes
import com.kin.athena.presentation.screens.home.viewModel.ApplicationListState
import com.kin.athena.presentation.screens.home.viewModel.HomeViewModel
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabaseUpdateWorker
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.Configuration
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import com.kin.athena.service.utils.manager.NetworkSpeedManager
import com.kin.athena.exitIfRestrictedBackup
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import javax.inject.Inject


var config = Configuration.load()

@AndroidEntryPoint
class MainActivity : AppCompatActivity() {
    private var settings: SettingsViewModel? = null
    private lateinit var navController: NavHostController
    
    @Inject
    lateinit var billingProvider: BillingProvider

    // The splash screen while it covers the app, and whether it is gone or may go; main thread only
    private var splashView: SplashScreenViewProvider? = null
    private var splashDone = false
    private var listReady = false
    private val splashHandler = Handler(Looper.getMainLooper())
    private val removeSplashLate = Runnable { removeSplash(by = "cap") }

    // Main thread only: set by the first frame the window draws (see dispatchKeyEvent)
    private var firstFrameDrawn = false

    // Main thread only: an activity this one started (a file picker, the VPN consent) is in front, see onStop
    private var startedOwnActivity = false
    private val hiddenHandler = Handler(Looper.getMainLooper())
    private val finishWhileHidden = Runnable { finishIfHiddenBehindService() }

    override fun onCreate(savedInstanceState: Bundle?) {
        // A full backup runs the process with the base Application: Hilt would crash in super.onCreate()
        if (exitIfRestrictedBackup()) return
        val splashScreen = installSplashScreen()
        super.onCreate(savedInstanceState)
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
            val listShown = settings?.defaultRoute.let { it == null || it == HomeRoutes.Home.route }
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
        // Once per opening of the app, not on every re-creation such as a rotation, nor on a return to a UI that was
        // closed while hidden
        if (savedInstanceState == null && !closedWhileHidden) {
            RuleDatabaseUpdateWorker.enqueueRefresh(this)
        }
        closedWhileHidden = false
        setupUI()
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        // While the splash screen holds the first frame, Compose recomposes but lays out only when it draws, so a
        // text field would handle a key against the layout of its old text and throw. Older Android versions send keys
        // to a window that has not drawn yet (newer ones wait for its first frame), so drop them; Back still works.
        if (!firstFrameDrawn && event.keyCode != KeyEvent.KEYCODE_BACK) return true
        return super.dispatchKeyEvent(event)
    }

    override fun startActivityForResult(intent: Intent, requestCode: Int, options: Bundle?) {
        startedOwnActivity = true
        super.startActivityForResult(intent, requestCode, options)
    }

    override fun onStart() {
        super.onStart()
        hiddenHandler.removeCallbacks(finishWhileHidden)
    }

    override fun onResume() {
        super.onResume()
        startedOwnActivity = false
        settings?.let {
            it.loadDefaultRoute()
            if (it.defaultRoute != HomeRoutes.Home.route) {
                if (it.settings.value.lockImmediately) {
                    navController.navigate(it.defaultRoute!!) { popUpToTop(navController) }
                }
            }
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
        // Billing is for the UI only: the Play billing connection does not stay with a VPN that runs on in the background
        if (!isChangingConfigurations && ::billingProvider.isInitialized) billingProvider.release()
        // The user left the app (home, recents, another app), not for an activity this one started
        if (!isChangingConfigurations && !isFinishing && !startedOwnActivity) {
            hiddenHandler.postDelayed(finishWhileHidden, FINISH_HIDDEN_AFTER_MILLIS)
        }
    }

    /**
     * Closes the stopped UI while a foreground service (the firewall) keeps the process alive. Such a process never
     * gets the background trim that frees the GPU memory of the windows it drew, and a window's renderer goes only with
     * the window; with no renderer left, Android 14 and later also release the GPU context. Recents opens the app again
     * at its start screen.
     */
    private fun finishIfHiddenBehindService() {
        if (isFinishing || lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) return
        val process = ActivityManager.RunningAppProcessInfo()
        ActivityManager.getMyMemoryState(process)
        if (process.importance > ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE) return
        Logger.debug { "[UI] Closing the hidden UI behind a foreground service importance=${process.importance}" }
        closedWhileHidden = true
        finish()
    }

    override fun onDestroy() {
        hiddenHandler.removeCallbacks(finishWhileHidden)
        if (closedWhileHidden) {
            // The removed window's renderer is freed by its cleaner after a collection, and an idle process may not
            // collect for a long time
            Handler(Looper.getMainLooper()).postDelayed({ Runtime.getRuntime().gc() }, GC_AFTER_CLOSE_MILLIS)
        }
        splashHandler.removeCallbacks(removeSplashLate)
        splashView?.remove()
        splashView = null
        super.onDestroy()
    }

    private fun setupUI() {
        setContent {
            navController = rememberNavController()

            settings = hiltViewModel<SettingsViewModel>().apply {
                val homeViewModel = hiltViewModel<HomeViewModel>()

                // Check for existing purchases on startup with timeout
                LaunchedEffect(Unit) {
                    try {
                        kotlinx.coroutines.withTimeoutOrNull(3000) {
                            billingProvider.getBillingInterface().checkExistingPurchases {
                                // User already owns premium, update settings
                                if (!settings.value.premiumUnlocked) {
                                    Logger.info("Restoring premium purchase from Play Store")
                                    update(settings.value.copy(premiumUnlocked = true))
                                }
                            }
                        } ?: Logger.warn("Billing check timed out after 3 seconds")
                    } catch (e: Exception) {
                        Logger.error("Failed to check existing purchases: ${e.message}", e)
                    }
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
                            startDestination = this@apply.defaultRoute!!,
                            homeViewModel = homeViewModel,
                            navController = navController
                        )
                    }
                }
            }
        }
    }

    private companion object {
        // Main thread only: finishIfHiddenBehindService closed the UI, so its next start is a return, not an opening
        var closedWhileHidden = false

        // A quick switch to another app and back keeps the screen as it was
        const val FINISH_HIDDEN_AFTER_MILLIS = 20_000L
        const val GC_AFTER_CLOSE_MILLIS = 1_000L

        // From the window's first frame: the list follows in one or two frames, a first start's scan in about a second
        // on a slow phone. Longer, and the splash screen goes anyway
        const val SPLASH_OVERLAY_MAX_MILLIS = 2000L
        const val SPLASH_FADE_MILLIS = 150L

        // Before Android 12 only: the window gets no input focus until it draws, so never hold the first frame for long
        const val SPLASH_HOLD_MAX_MILLIS = 1000L
    }
}