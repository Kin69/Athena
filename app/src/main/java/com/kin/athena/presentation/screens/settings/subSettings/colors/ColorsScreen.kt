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

package com.kin.athena.presentation.screens.settings.subSettings.colors

import androidx.compose.material.icons.rounded.BrightnessAuto
import androidx.compose.material.icons.rounded.Contrast
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material.icons.rounded.Wallpaper
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Translate
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import androidx.navigation.NavController
import com.kin.athena.R
import com.kin.athena.presentation.screens.home.viewModel.HomeViewModel
import com.kin.athena.presentation.screens.settings.components.IconType
import com.kin.athena.presentation.screens.settings.components.SettingsScaffold
import com.kin.athena.presentation.screens.settings.components.SettingType
import com.kin.athena.presentation.screens.settings.components.SettingsBox
import com.kin.athena.presentation.screens.settings.components.settingsContainer
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel

@Composable
fun ColorsScreen(
    navController: NavController,
    settings: SettingsViewModel,
    homeViewModel: HomeViewModel,
) {
    SettingsScaffold(
        settings = settings,
        title = stringResource(id = R.string.settings_colors),
        onBackNavClicked = { navController.navigateUp() }
    ) {
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.colors_system_theme),
                description = stringResource(id = R.string.colors_system_theme_desc),
                icon = IconType.VectorIcon(Icons.Rounded.BrightnessAuto),
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.automaticTheme,
                onSwitchEnabled = { settings.update(settings.settings.value.copy(automaticTheme = it)) }
            )
            SettingsBox(
                title = stringResource(id = R.string.colors_dark_theme),
                description = stringResource(id = R.string.colors_dark_theme_desc),
                isEnabled = !settings.settings.value.automaticTheme,
                icon = IconType.VectorIcon(Icons.Rounded.DarkMode),
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.darkTheme,
                onSwitchEnabled = {
                    settings.update(
                        settings.settings.value.copy(
                            automaticTheme = false,
                            darkTheme = it
                        )
                    )
                }
            )
            SettingsBox(
                title = stringResource(id = R.string.colors_amoled),
                description = stringResource(id = R.string.colors_amoled_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Contrast),
                actionType = SettingType.SWITCH,
                isEnabled = settings.settings.value.darkTheme,
                variable = settings.settings.value.amoledTheme,
                onSwitchEnabled = { settings.update(settings.settings.value.copy(amoledTheme = it)) }
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.colors_dynamic),
                description = stringResource(id = R.string.colors_dynamic_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Wallpaper),
                isEnabled = !settings.settings.value.automaticTheme,
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.dynamicTheme,
                onSwitchEnabled = {
                    settings.update(
                        settings.settings.value.copy(
                            automaticTheme = false,
                            dynamicTheme = it
                        )
                    )
                }
            )
            SettingsBox(
                title = stringResource(id = R.string.colors_accent_color),
                description = stringResource(id = R.string.colors_accent_color_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Palette),
                isEnabled = settings.settings.value.dynamicTheme,
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    AccentColorDialog(settings = settings, onExit = onExit)
                }
            )
            SettingsBox(
                title = stringResource(id = R.string.colors_dynamic_icons),
                description = stringResource(id = R.string.colors_dynamic_icons_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Apps),
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.useDynamicIcons,
                onSwitchEnabled = {
                    // The app list loads the icons for the new setting itself
                    settings.update(
                        settings.settings.value.copy(
                            useDynamicIcons = it
                        )
                    )
                }
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.colors_show_disable_dialog),
                description = stringResource(id =  R.string.colors_show_disable_dialog_desc),
                icon = IconType.VectorIcon(Icons.Rounded.GppMaybe),
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.showDialog,
                onSwitchEnabled = { settings.update(settings.settings.value.copy(showDialog = it)) }
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.colors_language),
                description = stringResource(id = R.string.language_description),
                icon = IconType.VectorIcon(Icons.Rounded.Translate),
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    LanguageDialog(settings) { onExit() }
                }
            )
        }
    }
}
