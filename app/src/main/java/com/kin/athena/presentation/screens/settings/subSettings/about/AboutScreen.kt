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

package com.kin.athena.presentation.screens.settings.subSettings.about

import androidx.compose.material.icons.rounded.Balance
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Forum
import androidx.compose.material.icons.rounded.Lightbulb
import androidx.compose.material.icons.rounded.NewReleases
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.PhotoCamera
import androidx.compose.material.icons.rounded.Redeem
import androidx.compose.runtime.Composable
import com.kin.athena.BuildConfig
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Email
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Translate
import androidx.compose.ui.res.stringResource
import androidx.navigation.NavController
import com.kin.athena.R
import com.kin.athena.core.utils.constants.AppConstants
import com.kin.athena.core.utils.constants.ProjectConstants
import com.kin.athena.core.utils.extensions.safeNavigate
import com.kin.athena.presentation.navigation.routes.HomeRoutes
import com.kin.athena.presentation.screens.settings.components.IconType
import com.kin.athena.presentation.screens.settings.components.SettingType
import com.kin.athena.presentation.screens.settings.components.SettingsBox
import com.kin.athena.presentation.screens.settings.components.SettingsScaffold
import com.kin.athena.presentation.screens.settings.components.settingsContainer
import com.kin.athena.presentation.screens.settings.subSettings.about.components.LogoWithBlob
import com.kin.athena.presentation.screens.settings.subSettings.about.components.SettingsVerification
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import androidx.compose.material.icons.rounded.Star
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.compose.ui.platform.LocalContext
import com.kin.athena.core.utils.extensions.openLink

@Composable
fun AboutScreen(
    navController: NavController,
    settings: SettingsViewModel,
) {
    val context = LocalContext.current
    
    // Function to handle rate app - tries Play Store first, falls back to web
    fun openRateApp() {
        try {
            // Try to open Play Store app first
            val playStoreIntent = Intent(Intent.ACTION_VIEW, Uri.parse(ProjectConstants.PLAY_STORE_URL))
            context.startActivity(playStoreIntent)
        } catch (e: ActivityNotFoundException) {
            // Fallback to web browser if Play Store app is not available
            try {
                val webIntent = Intent(Intent.ACTION_VIEW, Uri.parse(ProjectConstants.PLAY_STORE_WEB_URL))
                context.startActivity(webIntent)
            } catch (e: ActivityNotFoundException) {
                // Last fallback - open project page
                context.openLink(ProjectConstants.PROJECT_DOWNLOADS)
            }
        }
    }
    
    SettingsScaffold(
        settings = settings,
        title = stringResource(id = R.string.about_title),
        onBackNavClicked = { navController.navigateUp() }
    ) {
        item {
            LogoWithBlob {
                // The Debug screen (remove Athena's root rules, clear the hosts file) is in debug builds only
                if (BuildConfig.DEBUG) navController.safeNavigate(HomeRoutes.Debug.route)
            }
        }
        item {
            SettingsVerification(
                isValid = settings.getAppSignature() in ProjectConstants.SHA_256_SIGNING,
                title = stringResource(id = R.string.about_verified_build),
                description = stringResource(id = R.string.about_maintained_by) + " " + ProjectConstants.DEVELOPER
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.about_translator),
                description = stringResource(id = R.string.about_your_name),
                actionType = SettingType.TEXT,
                icon = IconType.VectorIcon(Icons.Rounded.Person),
            )
            SettingsBox(
                title = stringResource(id = R.string.details_version),
                description = settings.version,
                icon = IconType.VectorIcon(Icons.Rounded.Info),
                actionType = SettingType.TEXT,
            )
            SettingsBox(
                title = stringResource(id = R.string.about_build_type),
                description = settings.build,
                icon = IconType.VectorIcon(Icons.Rounded.Build),
                actionType = SettingType.TEXT,
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.about_latest_release),
                icon = IconType.VectorIcon(Icons.Rounded.NewReleases),
                actionType = SettingType.LINK,
                onLinkClicked = { context.openLink(ProjectConstants.PROJECT_DOWNLOADS) },
            )
            SettingsBox(
                title = stringResource(id = R.string.about_source_code),
                icon = IconType.VectorIcon(Icons.Rounded.Code),
                actionType = SettingType.LINK,
                onLinkClicked = { context.openLink(ProjectConstants.PROJECT_SOURCE_CODE) }
            )
            SettingsBox(
                title = stringResource(id = R.string.settings_license),
                description = stringResource(id = R.string.license_description),
                icon = IconType.VectorIcon(Icons.Rounded.Balance),
                actionType = SettingType.LINK,
                onLinkClicked = { context.openLink(ProjectConstants.LICENSE_URL) }
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.about_email),
                icon = IconType.VectorIcon(Icons.Rounded.Email),
                clipboardText = ProjectConstants.SUPPORT_MAIL,
                actionType = SettingType.CLIPBOARD,
            )
            SettingsBox(
                title = stringResource(id = R.string.about_discord),
                icon = IconType.VectorIcon(Icons.Rounded.Forum),
                actionType = SettingType.LINK,
                onLinkClicked = { context.openLink(ProjectConstants.SUPPORT_DISCORD) },
            )
            SettingsBox(
                title = stringResource(id = R.string.about_instagram),
                icon = IconType.VectorIcon(Icons.Rounded.PhotoCamera),
                actionType = SettingType.LINK,
                onLinkClicked = { context.openLink(ProjectConstants.SUPPORT_INSTAGRAM) },
            )
            SettingsBox(
                title = stringResource(id = R.string.about_feature),
                icon = IconType.VectorIcon(Icons.Rounded.Lightbulb),
                onLinkClicked = { context.openLink(ProjectConstants.GITHUB_FEATURE_REQUEST) },
                actionType = SettingType.LINK,
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.about_rate_app),
                description = stringResource(id = R.string.about_rate_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Star),
                actionType = SettingType.LINK,
                onLinkClicked = { openRateApp() }
            )
            SettingsBox(
                title = stringResource(id = R.string.about_translate),
                description = stringResource(id = R.string.about_translate_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Translate),
                actionType = SettingType.LINK,
                onLinkClicked = { context.openLink(AppConstants.Links.TRANSLATE) }
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.premium_code),
                icon = IconType.VectorIcon(Icons.Rounded.Redeem),
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    PremiumCodeDialog(
                        settings =  settings,
                        onExit = { onExit() },
                    )
                }
            )
        }
    }
}
