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

package com.kin.athena.presentation.theme

import androidx.compose.ui.graphics.luminance
import android.app.Activity
import android.content.Context
import android.graphics.drawable.ColorDrawable
import androidx.compose.material3.Typography
import android.os.Build
import android.view.WindowManager
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel


private fun getColorScheme(context: Context, isDarkTheme: Boolean, isDynamicTheme: Boolean, isAmoledTheme: Boolean, keyColor: Color, useSystemDynamic: Boolean): ColorScheme {
    val scheme = getBaseColorScheme(context, isDarkTheme, isDynamicTheme, isAmoledTheme, keyColor, useSystemDynamic)
    return if (isDarkTheme) scheme else scheme.withTintedPage()
}

/**
 * Light theme: the page and top bar take the tinted container colour and the boxes on it the near-white one, so the
 * page is coloured and what sits on it is white
 */
private fun ColorScheme.withTintedPage(): ColorScheme = copy(
    background = surfaceContainer,
    surfaceContainer = surfaceBright
)

private fun getBaseColorScheme(context: Context, isDarkTheme: Boolean, isDynamicTheme: Boolean, isAmoledTheme: Boolean, keyColor: Color, useSystemDynamic: Boolean): ColorScheme {
    if (isDynamicTheme) {
        // Dynamic Colors ON
        if (useSystemDynamic && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // Use system Material You colors (from wallpaper)
            if (isDarkTheme) {
                if (isAmoledTheme) {
                    return getDarkDynamicColorScheme(context).copy(background = Color.Black, surface = Color.Black)
                }
                return getDarkDynamicColorScheme(context)
            } else {
                return getLightDynamicColorScheme(context)
            }
        } else {
            // Use custom accent color generation
            if (isDarkTheme) {
                val darkScheme = generatePalette(keyColor, true)
                return if (isAmoledTheme) darkScheme.copy(background = Color.Black, surfaceContainerLow = Color.Black, surface = Color.Black) else darkScheme
            } else {
                return generatePalette(keyColor, false)
            }
        }
    } else {
        // Dynamic Colors OFF → Use original static color schemes
        if (isDarkTheme) {
            if (isAmoledTheme) {
                return darkScheme.copy(background = Color.Black, surfaceContainerLow = Color.Black, surface = Color.Black)
            }
            return darkScheme
        } else {
            return lightScheme
        }
    }
}

@Composable
fun EasyWallTheme(
    settingsModel: SettingsViewModel,
    content: @Composable () -> Unit
) {

    val context = LocalContext.current
    val activity = LocalView.current.context as Activity
    val settings = settingsModel.settings.value

    // Automatic: the system's light or dark mode (the app's night mode is then AUTO, so the configuration has the
    // system's) and, from Android 12, the wallpaper colours. Stored when they change, for the screens that read them
    val systemDark = isSystemInDarkTheme()
    val darkTheme = if (settings.automaticTheme) systemDark else settings.darkTheme
    val dynamicTheme = if (settings.automaticTheme) Build.VERSION.SDK_INT >= Build.VERSION_CODES.S else settings.dynamicTheme
    LaunchedEffect(settings.automaticTheme, darkTheme, dynamicTheme) {
        val stored = settingsModel.settings.value
        if (stored.automaticTheme && (stored.darkTheme != darkTheme || stored.dynamicTheme != dynamicTheme)) {
            settingsModel.update(stored.copy(darkTheme = darkTheme, dynamicTheme = dynamicTheme))
        }
    }

    if (settings.screenProtection) {
        activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    } else {
        activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    val useSystemDynamic = settings.customColor == SYSTEM_COLORS // Use system colors if user hasn't picked custom color
    val colorScheme = getColorScheme(context, darkTheme, dynamicTheme, settings.amoledTheme, Color(settings.customColor), useSystemDynamic)

    // The window under the app has the page colour, as the splash screen: no other colour shows before a frame draws
    val pageColor = colorScheme.background.toArgb()
    SideEffect {
        activity.window.setBackgroundDrawable(ColorDrawable(pageColor))
        WindowCompat.getInsetsController(activity.window, activity.window.decorView).isAppearanceLightStatusBars = !darkTheme
    }

    // The system's copy of the theme, for the splash screen (Android 12+)
    val nightMode = nightModeFor(settings.automaticTheme, darkTheme)
    val splashStyle = splashStyleFor(dynamicTheme, settings.amoledTheme, settings.customColor)
    LaunchedEffect(nightMode, splashStyle) {
        activity.syncWindowTheme(nightMode, splashStyle, settingsModel.settings.value.appliedWindowTheme)?.let { applied ->
            settingsModel.update(settingsModel.settings.value.copy(appliedWindowTheme = applied))
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = Typography(),
        content = content
    )
}

/** A light scheme: light mode keeps the new pale icon colours, dark mode the original stronger ones */
val ColorScheme.isLight: Boolean get() = background.luminance() > 0.5f
