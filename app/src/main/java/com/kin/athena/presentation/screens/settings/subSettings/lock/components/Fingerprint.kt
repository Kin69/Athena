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

package com.kin.athena.presentation.screens.settings.subSettings.lock.components

import android.content.Context
import android.content.ContextWrapper
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.navigation.NavController
import com.kin.athena.R
import com.kin.athena.core.utils.extensions.popUpToTop
import com.kin.athena.presentation.navigation.routes.HomeRoutes
import com.kin.athena.presentation.navigation.routes.SettingRoutes
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel

@Composable
fun FingerprintLock(
    settingsViewModel: SettingsViewModel,
    navController: NavController
) {
    val context = LocalContext.current
    val activity = remember(context) { context.findFragmentActivity() }
    val lifecycleOwner = LocalLifecycleOwner.current
    // The system's reason the last prompt ended without success, shown under the icon
    var error by remember { mutableStateOf<String?>(null) }

    BackHandler {
        if (settingsViewModel.settings.value.fingerprint) {
            (context as? ComponentActivity)?.finish()
        } else {
            navController.navigateUp()
        }
    }

    fun prompt() {
        // A prompt can only be attached to a started activity; on a stopped one androidx.biometric throws
        if (activity == null || !lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) return
        error = null
        val canAuthenticate = BiometricManager.from(activity).canAuthenticate(BIOMETRIC_WEAK or DEVICE_CREDENTIAL)
        if (canAuthenticate != BiometricManager.BIOMETRIC_SUCCESS && canAuthenticate != BiometricManager.BIOMETRIC_STATUS_UNKNOWN) {
            if (settingsViewModel.settings.value.fingerprint) {
                // No fingerprint and no screen lock left on the phone (only its owner can remove the screen lock):
                // nothing could ever unlock Athena, so its fingerprint lock is lifted instead of locking the owner out
                settingsViewModel.update(
                    settingsViewModel.settings.value.copy(fingerprint = false, defaultRoute = HomeRoutes.Home.route)
                )
                settingsViewModel.loadDefaultRoute()
                navController.navigate(HomeRoutes.Home.route) { popUpToTop(navController) }
            } else {
                error = activity.getString(R.string.lock_fingerprint_unavailable)
            }
            return
        }
        showBiometricPrompt(
            activity = activity,
            onAuthSuccess = {
                settingsViewModel.update(
                    settingsViewModel.settings.value.copy(
                        passcode = null,
                        fingerprint = true,
                        pattern = null
                    )
                )
                settingsViewModel.updateDefaultRoute(SettingRoutes.LockScreen.createRoute(null))
                navController.navigate(HomeRoutes.Home.route) { popUpToTop(navController) }
            },
            onAuthError = { code, message ->
                when (code) {
                    // Closed by the system, e.g. the app went to the background: asked again when it is back
                    BiometricPrompt.ERROR_CANCELED -> Unit
                    // Closed by the user: setting up stops, unlocking waits for a tap on the icon
                    BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_NEGATIVE_BUTTON ->
                        if (!settingsViewModel.settings.value.fingerprint) navController.navigateUp()
                    else -> error = message
                }
            }
        )
    }

    // Asked when the screen opens and each time the app comes back; never in a loop after an error or a cancel
    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) { prompt() }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(
            imageVector = Icons.Rounded.Fingerprint,
            contentDescription = stringResource(R.string.lock_fingerprint),
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier
                .size(96.dp)
                .clip(CircleShape)
                .clickable(role = Role.Button) { prompt() }
                .padding(16.dp)
        )
        Text(
            text = error ?: stringResource(R.string.lock_fingerprint_retry),
            color = if (error != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 16.dp)
        )
    }
}

/** The activity behind a Compose context, which can be wrapped (per-app language, theme). */
private fun Context.findFragmentActivity(): FragmentActivity? {
    var current: Context? = this
    while (current is ContextWrapper) {
        if (current is FragmentActivity) return current
        current = current.baseContext
    }
    return null
}

fun showBiometricPrompt(
    activity: FragmentActivity,
    onAuthSuccess: () -> Unit,
    onAuthError: (code: Int, message: String) -> Unit
) {
    val biometricPrompt = BiometricPrompt(
        activity,
        ContextCompat.getMainExecutor(activity),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onAuthSuccess()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onAuthError(errorCode, errString.toString())
            }

            // A finger that does not match: the prompt stays open and says so itself
        })

    // The phone's screen lock is accepted too, so removing every fingerprint never locks the user out of Athena
    val promptInfo = BiometricPrompt.PromptInfo.Builder()
        .setTitle(activity.getString(R.string.lock_fingerprint))
        .setSubtitle(activity.getString(R.string.app_name))
        .setAllowedAuthenticators(BIOMETRIC_WEAK or DEVICE_CREDENTIAL)
        .build()

    biometricPrompt.authenticate(promptInfo)
}
