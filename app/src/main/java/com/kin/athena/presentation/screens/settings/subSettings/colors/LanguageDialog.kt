/*
 * Copyright (C) 2026 Vexzure
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

package com.kin.athena.presentation.screens.settings.subSettings.colors

import android.content.res.Resources
import android.os.Build
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.core.os.LocaleListCompat
import com.kin.athena.R
import com.kin.athena.presentation.screens.settings.components.ChoiceDialog
import com.kin.athena.presentation.screens.settings.components.ChoiceRow
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import com.kin.athena.presentation.theme.persistAppLocales
import java.util.Locale

/**
 * The app's language: each language under its own name, with its name in the current language below it, and the
 * system's language first. Choosing one applies it and closes the dialog.
 */
@Composable
fun LanguageDialog(settingsViewModel: SettingsViewModel, onExit: () -> Unit) {
    val context = LocalContext.current
    val appLocale = LocalConfiguration.current.locales[0]
    val systemLocale = remember { Resources.getSystem().configuration.locales[0] }
    val tags = remember { settingsViewModel.getSupportedLanguages(context).values.toList() }
    val chosen = AppCompatDelegate.getApplicationLocales()[0]?.toLanguageTag().orEmpty()

    fun choose(tag: String) {
        onExit()
        if (tag == chosen) return
        if (tag.isNotEmpty()) {
            AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(tag))
            // With the app's night mode set, Android 13+ would store the language only until a reboot
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) context.persistAppLocales()
        } else {
            AppCompatDelegate.setApplicationLocales(LocaleListCompat.getEmptyLocaleList())
        }
    }

    ChoiceDialog(title = stringResource(R.string.colors_language), onExit = onExit) {
        item {
            ChoiceRow(
                title = stringResource(R.string.colors_system_language),
                subtitle = systemLocale.nativeName(),
                selected = chosen.isEmpty(),
                onClick = { choose("") }
            )
        }
        items(tags) { tag ->
            val locale = Locale.forLanguageTag(tag)
            val native = locale.nativeName()
            val inAppLanguage = locale.getDisplayName(appLocale).replaceFirstChar { it.titlecase(appLocale) }
            ChoiceRow(
                title = native,
                // English under English says nothing new
                subtitle = inAppLanguage.takeIf { it != native },
                selected = tag == chosen,
                onClick = { choose(tag) }
            )
        }
    }
}

/** The language's name in itself, starting with a capital as in a list: "Español", "Slovenčina" */
private fun Locale.nativeName(): String = getDisplayName(this).replaceFirstChar { it.titlecase(this) }
