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

import android.os.Bundle
import android.os.SystemClock
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.hilt.navigation.compose.hiltViewModel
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
    private val viewModel by viewModels<MainViewModel>()
    private var settings: SettingsViewModel? = null
    private lateinit var navController: NavHostController
    
    @Inject
    lateinit var billingProvider: BillingProvider

    override fun onCreate(savedInstanceState: Bundle?) {
        // A full backup runs the process with the base Application: Hilt would crash in super.onCreate()
        if (exitIfRestrictedBackup()) return
        val splashScreen = installSplashScreen()
        super.onCreate(savedInstanceState)
        billingProvider.setActivity(this)
        // The window gets no input focus until it draws, so never hold the first frame for long
        val splashDeadline = SystemClock.uptimeMillis() + SPLASH_MAX_MILLIS
        splashScreen.setKeepOnScreenCondition {
            !viewModel.isReady.value && SystemClock.uptimeMillis() < splashDeadline
        }
        enableEdgeToEdge()
        // Once per opening of the app, not on every re-creation such as a rotation
        if (savedInstanceState == null) {
            RuleDatabaseUpdateWorker.enqueueRefresh(this)
        }
        setupUI()
    }

    override fun onResume() {
        super.onResume()
        settings?.let {
            it.loadDefaultRoute()
            if (it.defaultRoute != HomeRoutes.Home.route) {
                if (it.settings.value.lockImmediately) {
                    navController.navigate(it.defaultRoute!!) { popUpToTop(navController) }
                }
            }
        }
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
                            billingProvider.getBillingInterface()?.checkExistingPurchases {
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
                    
                    // Hide the splash screen once the stored list or the error can be drawn; a first start's scan waits for the cap
                    LaunchedEffect(homeViewModel.applicationState.value) {
                        val state = homeViewModel.applicationState.value
                        if (state is ApplicationListState.Success || state is ApplicationListState.Error) {
                            viewModel.showSlashScreen(true)
                        }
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
        const val SPLASH_MAX_MILLIS = 1000L
    }
}