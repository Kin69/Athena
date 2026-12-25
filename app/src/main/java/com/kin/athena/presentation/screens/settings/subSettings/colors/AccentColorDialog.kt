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

import android.os.Build
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.kin.athena.R
import com.kin.athena.presentation.screens.settings.components.ChoiceDialog
import com.kin.athena.presentation.screens.settings.components.ChoiceRow
import com.kin.athena.presentation.screens.settings.components.choiceBox
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import com.kin.athena.presentation.theme.PALETTE_COLORS
import com.kin.athena.presentation.theme.SYSTEM_COLORS

/** The accent colour: the wallpaper's colours first, then the presets. Choosing one applies it and closes the dialog. */
@Composable
fun AccentColorDialog(settings: SettingsViewModel, onExit: () -> Unit) {
    val context = LocalContext.current
    val chosen = settings.settings.value.customColor
    // The wallpaper's accent, shown beside its row (Android 12+ only has one)
    val wallpaperColor = remember {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) dynamicLightColorScheme(context).primary else null
    }

    fun choose(color: Int) {
        settings.update(settings.settings.value.copy(customColor = color))
        onExit()
    }

    ChoiceDialog(title = stringResource(R.string.colors_accent_color), onExit = onExit) {
        item {
            ChoiceRow(
                title = stringResource(R.string.colors_use_system_colors),
                subtitle = null,
                selected = chosen == SYSTEM_COLORS,
                onClick = { choose(SYSTEM_COLORS) },
                leading = {
                    if (wallpaperColor != null) {
                        Box(Modifier.size(24.dp).clip(CircleShape).background(wallpaperColor))
                    } else {
                        Icon(Icons.Rounded.Palette, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            )
        }
        item {
            Column(
                modifier = Modifier
                    .choiceBox()
                    .padding(horizontal = 8.dp, vertical = 14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                PALETTE_COLORS.chunked(4).forEach { rowColors ->
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                        rowColors.forEach { color ->
                            Swatch(
                                color = color,
                                selected = chosen == color.toArgb(),
                                name = stringResource(R.string.colors_swatch, PALETTE_COLORS.indexOf(color) + 1, PALETTE_COLORS.size),
                                onClick = { choose(color.toArgb()) }
                            )
                        }
                    }
                }
            }
        }
    }
}

/** A colour to choose: when chosen it shrinks inside a ring of itself and carries a tick, as the system's picker does */
@Composable
private fun Swatch(color: Color, selected: Boolean, name: String, onClick: () -> Unit) {
    val inset by animateDpAsState(if (selected) 7.dp else 0.dp, label = "swatchInset")
    Box(
        modifier = Modifier
            .size(54.dp)
            .clip(CircleShape)
            .then(if (selected) Modifier.border(3.dp, color, CircleShape) else Modifier)
            // A choice among the colours: its number, "selected" and the radio role
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick)
            .semantics { contentDescription = name }
            .padding(inset),
        contentAlignment = Alignment.Center
    ) {
        Box(Modifier.fillMaxSize().clip(CircleShape).background(color))
        if (selected) {
            Icon(
                imageVector = Icons.Rounded.Check,
                contentDescription = null, // the swatch says it is selected
                tint = if (color.luminance() > 0.5f) Color.Black else Color.White,
                modifier = Modifier.size(22.dp)
            )
        }
    }
}
