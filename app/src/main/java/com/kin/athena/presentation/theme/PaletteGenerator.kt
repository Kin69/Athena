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

import androidx.compose.material3.ColorScheme
import androidx.compose.runtime.Stable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import com.kin.athena.presentation.theme.color.Hct
import com.kin.athena.presentation.theme.color.SchemeContent

@Stable
fun generatePalette(keyColor: Color, isDark: Boolean): ColorScheme {
    val scheme = SchemeContent(Hct.fromInt(keyColor.toArgb()), isDark)

    return ColorScheme(
        background = scheme.background.toColor(),
        error = scheme.error.toColor(),
        errorContainer = scheme.errorContainer.toColor(),
        inverseOnSurface = scheme.inverseOnSurface.toColor(),
        inversePrimary = scheme.inversePrimary.toColor(),
        inverseSurface = scheme.inverseSurface.toColor(),
        onBackground = scheme.onBackground.toColor(),
        onError = scheme.onError.toColor(),
        onErrorContainer = scheme.onErrorContainer.toColor(),
        onPrimary = scheme.onPrimary.toColor(),
        onPrimaryContainer = scheme.onPrimaryContainer.toColor(),
        onSecondary = scheme.onSecondary.toColor(),
        onSecondaryContainer = scheme.onSecondaryContainer.toColor(),
        onSurface = scheme.onSurface.toColor(),
        onSurfaceVariant = scheme.onSurfaceVariant.toColor(),
        onTertiary = scheme.onTertiary.toColor(),
        onTertiaryContainer = scheme.onTertiaryContainer.toColor(),
        outline = scheme.outline.toColor(),
        outlineVariant = scheme.outlineVariant.toColor(),
        primary = scheme.primary.toColor(),
        primaryContainer = scheme.primaryContainer.toColor(),
        scrim = scheme.scrim.toColor(),
        secondary = scheme.secondary.toColor(),
        secondaryContainer = scheme.secondaryContainer.toColor(),
        surface = scheme.surface.toColor(),
        surfaceBright = scheme.surfaceBright.toColor(),
        surfaceContainer = scheme.surfaceContainer.toColor(),
        surfaceContainerLow = scheme.surfaceContainerLow.toColor(),
        surfaceContainerLowest = scheme.surfaceContainerLowest.toColor(),
        surfaceContainerHigh = scheme.surfaceContainerHigh.toColor(),
        surfaceContainerHighest = scheme.surfaceContainerHighest.toColor(),
        surfaceDim = scheme.surfaceDim.toColor(),
        surfaceTint = scheme.surfaceTint.toColor(),
        surfaceVariant = scheme.surfaceVariant.toColor(),
        tertiary = scheme.tertiary.toColor(),
        tertiaryContainer = scheme.tertiaryContainer.toColor(),
    ).withFixedColors(scheme)
}

/**
 * The fixed colours (the Premium bar's) from [keyColor], for the static schemes: without them Compose fills in its
 * own purple ones
 */
fun ColorScheme.withFixedColors(keyColor: Color): ColorScheme =
    withFixedColors(SchemeContent(Hct.fromInt(keyColor.toArgb()), false))

private fun ColorScheme.withFixedColors(scheme: SchemeContent): ColorScheme = copy(
    primaryFixed = scheme.primaryFixed.toColor(),
    primaryFixedDim = scheme.primaryFixedDim.toColor(),
    onPrimaryFixed = scheme.onPrimaryFixed.toColor(),
    onPrimaryFixedVariant = scheme.onPrimaryFixedVariant.toColor(),
    secondaryFixed = scheme.secondaryFixed.toColor(),
    secondaryFixedDim = scheme.secondaryFixedDim.toColor(),
    onSecondaryFixed = scheme.onSecondaryFixed.toColor(),
    onSecondaryFixedVariant = scheme.onSecondaryFixedVariant.toColor(),
    tertiaryFixed = scheme.tertiaryFixed.toColor(),
    tertiaryFixedDim = scheme.tertiaryFixedDim.toColor(),
    onTertiaryFixed = scheme.onTertiaryFixed.toColor(),
    onTertiaryFixedVariant = scheme.onTertiaryFixedVariant.toColor(),
)

private fun SchemeContent.Role.toColor(): Color = Color(argb)
