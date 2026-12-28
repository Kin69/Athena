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

import android.app.Activity
import android.app.LocaleManager
import android.app.UiModeManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import androidx.annotation.RequiresApi
import androidx.annotation.StyleRes
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import com.kin.athena.BuildConfig
import com.kin.athena.R
import com.kin.athena.core.logging.Logger

/** Settings.customColor when the user has not picked an accent: the system's (wallpaper) colours */
const val SYSTEM_COLORS = -7896468

// Theme.EasySplash.AccentN and its .Amoled, for PALETTE_COLORS[N - 1]
private val ACCENT_SPLASH_STYLES = intArrayOf(
    R.style.Theme_EasySplash_Accent1, R.style.Theme_EasySplash_Accent2, R.style.Theme_EasySplash_Accent3,
    R.style.Theme_EasySplash_Accent4, R.style.Theme_EasySplash_Accent5, R.style.Theme_EasySplash_Accent6,
    R.style.Theme_EasySplash_Accent7, R.style.Theme_EasySplash_Accent8, R.style.Theme_EasySplash_Accent9,
    R.style.Theme_EasySplash_Accent10, R.style.Theme_EasySplash_Accent11, R.style.Theme_EasySplash_Accent12
)
private val ACCENT_AMOLED_SPLASH_STYLES = intArrayOf(
    R.style.Theme_EasySplash_Accent1_Amoled, R.style.Theme_EasySplash_Accent2_Amoled,
    R.style.Theme_EasySplash_Accent3_Amoled, R.style.Theme_EasySplash_Accent4_Amoled,
    R.style.Theme_EasySplash_Accent5_Amoled, R.style.Theme_EasySplash_Accent6_Amoled,
    R.style.Theme_EasySplash_Accent7_Amoled, R.style.Theme_EasySplash_Accent8_Amoled,
    R.style.Theme_EasySplash_Accent9_Amoled, R.style.Theme_EasySplash_Accent10_Amoled,
    R.style.Theme_EasySplash_Accent11_Amoled, R.style.Theme_EasySplash_Accent12_Amoled
)

/** UiModeManager's night mode for the theme setting: automatic follows the system */
internal fun nightModeFor(automaticTheme: Boolean, darkTheme: Boolean): Int = when {
    automaticTheme -> UiModeManager.MODE_NIGHT_AUTO
    darkTheme -> UiModeManager.MODE_NIGHT_YES
    else -> UiModeManager.MODE_NIGHT_NO
}

/**
 * The splash theme (res/values-v31/splash_themes.xml) with the page and logo colours of these theme settings, light or
 * dark through the app's night mode. A custom accent takes the nearest preset.
 */
@StyleRes
internal fun splashStyleFor(dynamicTheme: Boolean, amoledTheme: Boolean, customColor: Int): Int = when {
    !dynamicTheme -> if (amoledTheme) R.style.Theme_EasySplash_Static_Amoled else R.style.Theme_EasySplash_Static
    customColor == SYSTEM_COLORS ->
        if (amoledTheme) R.style.Theme_EasySplash_Dynamic_Amoled else R.style.Theme_EasySplash_Dynamic
    else -> nearestPaletteColor(customColor).let { if (amoledTheme) ACCENT_AMOLED_SPLASH_STYLES[it] else ACCENT_SPLASH_STYLES[it] }
}

/** The index in PALETTE_COLORS of [color], or of the nearest one (an accent from a backup, for example) */
private fun nearestPaletteColor(color: Int): Int {
    val c = Color(color)
    return PALETTE_COLORS.indices.minBy { i ->
        val p = PALETTE_COLORS[i]
        if (p.toArgb() == color) -1f
        else (p.red - c.red).let { it * it } + (p.green - c.green).let { it * it } + (p.blue - c.blue).let { it * it }
    }
}

/**
 * Gives the system Athena's theme (Android 12+), for what it draws before the app runs: the app's night mode
 * (UiModeManager, also the app's own configuration, so the splash screen of every launch is light or dark like the app)
 * and the splash theme of the next fresh launch. Both are kept by the system, so each is set only when it differs from
 * [applied] (Settings.appliedWindowTheme), the splash theme also once per app version.
 *
 * Returns the new value for Settings.appliedWindowTheme, or null when it did not change.
 */
internal fun Activity.syncWindowTheme(nightMode: Int, @StyleRes splashStyle: Int, applied: String?): String? {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return null
    val splashName = resources.getResourceEntryName(splashStyle)
    val key = "$nightMode;$splashName;${BuildConfig.VERSION_CODE}"
    val last = applied?.split(';')
    // A forced mode the configuration does not have: the system lost it (a device restore of the app's data)
    val configNight = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
    val nightLost = nightMode == UiModeManager.MODE_NIGHT_YES && configNight != Configuration.UI_MODE_NIGHT_YES ||
        nightMode == UiModeManager.MODE_NIGHT_NO && configNight != Configuration.UI_MODE_NIGHT_NO
    // Unknown (first start, cleared or restored settings): set it, a no-op when the system has it already
    if (last?.getOrNull(0) != nightMode.toString() || nightLost) {
        Logger.debug { "[Theme] App night mode $nightMode (was ${last?.getOrNull(0)}, lost=$nightLost)" }
        getSystemService(UiModeManager::class.java).setApplicationNightMode(nightMode)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) persistAppLocales()
    }
    if (last?.getOrNull(1) != splashName || last?.getOrNull(2) != BuildConfig.VERSION_CODE.toString()) {
        Logger.debug { "[Theme] Splash theme $splashName" }
        splashScreen.setSplashScreenTheme(splashStyle)
    }
    return key.takeIf { it != applied }
}

/**
 * Stores the app language again after the app's night mode or language changed (Android 13+). Android keeps both in
 * one record and writes it to disk with only the night mode when the night mode differs from what is pending
 * (PackageConfigPersister.updateFromImpl), so the language would be gone after a reboot. A second language change
 * while that write is pending is merged into it. Does nothing without an app language.
 */
@RequiresApi(Build.VERSION_CODES.TIRAMISU)
fun Context.persistAppLocales() {
    val localeManager = getSystemService(LocaleManager::class.java) ?: return
    val locales = localeManager.applicationLocales
    if (locales.isEmpty) return
    localeManager.applicationLocales = LocaleList.getEmptyLocaleList()
    localeManager.applicationLocales = locales
    Logger.debug { "[Theme] App language ${locales.toLanguageTags()} stored again" }
}
