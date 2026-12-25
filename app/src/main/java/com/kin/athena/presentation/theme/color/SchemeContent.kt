/*
 * Copyright 2021-2025 Google LLC
 * Modifications Copyright (C) 2026 Vexzure
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// From material-color-utilities (github.com/material-foundation/material-color-utilities, commit 1a34bd2):
// scheme/SchemeContent, dynamiccolor/ColorSpec2021 (the spec SchemeContent always uses), DynamicColor, contrast/Contrast,
// palettes/TonalPalette, temperature/TemperatureCache and dislike/DislikeAnalyzer, translated to Kotlin, merged into one
// file and cut down to the 36 Compose color roles of SchemeContent at standard contrast (contrast level 0, so every
// ContrastCurve is its "normal" value). The arithmetic is unchanged.

package com.kin.athena.presentation.theme.color

import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

/** A scheme that keeps the source color's chroma: the primary container is the source color itself. */
internal class SchemeContent(private val sourceColorHct: Hct, private val isDark: Boolean) {
    private val primaryPalette = TonalPalette(sourceColorHct.hue, sourceColorHct.chroma)
    private val secondaryPalette = TonalPalette(
        sourceColorHct.hue, max(sourceColorHct.chroma - 32.0, sourceColorHct.chroma * 0.5),
    )
    private val tertiaryPalette = fixIfDisliked(analogousColor(sourceColorHct)).let { TonalPalette(it.hue, it.chroma) }
    private val neutralPalette = TonalPalette(sourceColorHct.hue, sourceColorHct.chroma / 8.0)
    private val neutralVariantPalette = TonalPalette(sourceColorHct.hue, (sourceColorHct.chroma / 8.0) + 4.0)
    private val errorPalette = TonalPalette(25.0, 84.0)

    /**
     * A color role: its palette, its standard tone, the role it sits on and the contrast it needs there, and the role
     * it is paired with (container first) to keep a tone distance of [DELTA].
     */
    inner class Role(
        private val palette: TonalPalette,
        val tone: () -> Double,
        val isBackground: Boolean = false,
        val background: (() -> Role)? = null,
        val contrast: Double = 1.0,
        val toneDeltaPair: (() -> Pair<Role, Role>)? = null,
    ) {
        val argb: Int get() = palette.getHct(getTone(this)).argb
    }

    private fun highestSurface(): Role = if (isDark) surfaceBright else surfaceDim

    val background: Role = Role(neutralPalette, { if (isDark) 6.0 else 98.0 }, isBackground = true)
    val onBackground: Role = Role(neutralPalette, { if (isDark) 90.0 else 10.0 }, background = { background }, contrast = 3.0)
    val surface: Role = Role(neutralPalette, { if (isDark) 6.0 else 98.0 }, isBackground = true)
    val surfaceDim: Role = Role(neutralPalette, { if (isDark) 6.0 else 87.0 }, isBackground = true)
    val surfaceBright: Role = Role(neutralPalette, { if (isDark) 24.0 else 98.0 }, isBackground = true)
    val surfaceContainerLowest: Role = Role(neutralPalette, { if (isDark) 4.0 else 100.0 }, isBackground = true)
    val surfaceContainerLow: Role = Role(neutralPalette, { if (isDark) 10.0 else 96.0 }, isBackground = true)
    val surfaceContainer: Role = Role(neutralPalette, { if (isDark) 12.0 else 94.0 }, isBackground = true)
    val surfaceContainerHigh: Role = Role(neutralPalette, { if (isDark) 17.0 else 92.0 }, isBackground = true)
    val surfaceContainerHighest: Role = Role(neutralPalette, { if (isDark) 22.0 else 90.0 }, isBackground = true)
    val onSurface: Role = Role(neutralPalette, { if (isDark) 90.0 else 10.0 }, background = ::highestSurface, contrast = 7.0)
    val surfaceVariant: Role = Role(neutralVariantPalette, { if (isDark) 30.0 else 90.0 }, isBackground = true)
    val onSurfaceVariant: Role =
        Role(neutralVariantPalette, { if (isDark) 80.0 else 30.0 }, background = ::highestSurface, contrast = 4.5)
    val inverseSurface: Role = Role(neutralPalette, { if (isDark) 90.0 else 20.0 }, isBackground = true)
    val inverseOnSurface: Role =
        Role(neutralPalette, { if (isDark) 20.0 else 95.0 }, background = { inverseSurface }, contrast = 7.0)
    val outline: Role = Role(neutralVariantPalette, { if (isDark) 60.0 else 50.0 }, background = ::highestSurface, contrast = 3.0)
    val outlineVariant: Role =
        Role(neutralVariantPalette, { if (isDark) 30.0 else 80.0 }, background = ::highestSurface, contrast = 1.0)
    val scrim: Role = Role(neutralPalette, { 0.0 })
    val surfaceTint: Role = Role(primaryPalette, { if (isDark) 80.0 else 40.0 }, isBackground = true)

    val primary: Role = Role(
        primaryPalette, { if (isDark) 80.0 else 40.0 }, isBackground = true, background = ::highestSurface,
        contrast = 4.5, toneDeltaPair = { primaryContainer to primary },
    )
    val onPrimary: Role = Role(primaryPalette, { if (isDark) 20.0 else 100.0 }, background = { primary }, contrast = 7.0)
    val primaryContainer: Role = Role(
        primaryPalette, { sourceColorHct.tone }, isBackground = true, background = ::highestSurface,
        contrast = 1.0, toneDeltaPair = { primaryContainer to primary },
    )
    val onPrimaryContainer: Role = Role(
        primaryPalette, { foregroundTone(primaryContainer.tone(), 4.5) }, background = { primaryContainer },
        contrast = 4.5,
    )
    val inversePrimary: Role =
        Role(primaryPalette, { if (isDark) 40.0 else 80.0 }, background = { inverseSurface }, contrast = 4.5)

    val secondary: Role = Role(
        secondaryPalette, { if (isDark) 80.0 else 40.0 }, isBackground = true, background = ::highestSurface,
        contrast = 4.5, toneDeltaPair = { secondaryContainer to secondary },
    )
    val onSecondary: Role = Role(secondaryPalette, { if (isDark) 20.0 else 100.0 }, background = { secondary }, contrast = 7.0)
    val secondaryContainer: Role = Role(
        secondaryPalette,
        {
            findDesiredChromaByTone(
                secondaryPalette.hue, secondaryPalette.chroma, if (isDark) 30.0 else 90.0, !isDark,
            )
        },
        isBackground = true, background = ::highestSurface, contrast = 1.0,
        toneDeltaPair = { secondaryContainer to secondary },
    )
    val onSecondaryContainer: Role = Role(
        secondaryPalette, { foregroundTone(secondaryContainer.tone(), 4.5) }, background = { secondaryContainer },
        contrast = 4.5,
    )

    val tertiary: Role = Role(
        tertiaryPalette, { if (isDark) 80.0 else 40.0 }, isBackground = true, background = ::highestSurface,
        contrast = 4.5, toneDeltaPair = { tertiaryContainer to tertiary },
    )
    val onTertiary: Role = Role(tertiaryPalette, { if (isDark) 20.0 else 100.0 }, background = { tertiary }, contrast = 7.0)
    val tertiaryContainer: Role = Role(
        tertiaryPalette, { fixIfDisliked(tertiaryPalette.getHct(sourceColorHct.tone)).tone }, isBackground = true,
        background = ::highestSurface, contrast = 1.0, toneDeltaPair = { tertiaryContainer to tertiary },
    )
    val onTertiaryContainer: Role = Role(
        tertiaryPalette, { foregroundTone(tertiaryContainer.tone(), 4.5) }, background = { tertiaryContainer },
        contrast = 4.5,
    )

    val error: Role = Role(
        errorPalette, { if (isDark) 80.0 else 40.0 }, isBackground = true, background = ::highestSurface,
        contrast = 4.5, toneDeltaPair = { errorContainer to error },
    )
    val onError: Role = Role(errorPalette, { if (isDark) 20.0 else 100.0 }, background = { error }, contrast = 7.0)
    val errorContainer: Role = Role(
        errorPalette, { if (isDark) 30.0 else 90.0 }, isBackground = true, background = ::highestSurface,
        contrast = 1.0, toneDeltaPair = { errorContainer to error },
    )
    val onErrorContainer: Role =
        Role(errorPalette, { if (isDark) 90.0 else 30.0 }, background = { errorContainer }, contrast = 4.5)

    // The fixed roles (MaterialDynamicColors.*Fixed*): the same tones in light and dark
    val primaryFixed: Role = Role(primaryPalette, { 90.0 })
    val primaryFixedDim: Role = Role(primaryPalette, { 80.0 })
    val onPrimaryFixed: Role = Role(primaryPalette, { 10.0 })
    val onPrimaryFixedVariant: Role = Role(primaryPalette, { 30.0 })
    val secondaryFixed: Role = Role(secondaryPalette, { 90.0 })
    val secondaryFixedDim: Role = Role(secondaryPalette, { 80.0 })
    val onSecondaryFixed: Role = Role(secondaryPalette, { 10.0 })
    val onSecondaryFixedVariant: Role = Role(secondaryPalette, { 30.0 })
    val tertiaryFixed: Role = Role(tertiaryPalette, { 90.0 })
    val tertiaryFixedDim: Role = Role(tertiaryPalette, { 80.0 })
    val onTertiaryFixed: Role = Role(tertiaryPalette, { 10.0 })
    val onTertiaryFixedVariant: Role = Role(tertiaryPalette, { 30.0 })

    /** ColorSpec2021.getTone: the role's tone, moved as little as needed to reach its contrast. */
    private fun getTone(color: Role): Double {
        val toneDeltaPair = color.toneDeltaPair?.invoke()

        // Case 1: dual foreground, pair of colors with delta constraint.
        if (toneDeltaPair != null) {
            // Every pair here is TonePolarity.NEARER with stayTogether = false: the container (role A) is nearer.
            val nearer = toneDeltaPair.first
            val farther = toneDeltaPair.second
            val amNearer = color === nearer
            val expansionDir = if (isDark) 1.0 else -1.0
            var nTone = nearer.tone()
            var fTone = farther.tone()

            // 1st round: solve to min, each
            val bg = color.background?.invoke()
            if (bg != null) {
                val nContrast = nearer.contrast
                val fContrast = farther.contrast
                val bgTone = getTone(bg)

                // If a color is good enough, it is not adjusted.
                if (Contrast.ratioOfTones(bgTone, nTone) < nContrast) {
                    nTone = foregroundTone(bgTone, nContrast)
                }
                if (Contrast.ratioOfTones(bgTone, fTone) < fContrast) {
                    fTone = foregroundTone(bgTone, fContrast)
                }
            }

            // If constraint is not satisfied, try another round.
            if ((fTone - nTone) * expansionDir < DELTA) {
                // 2nd round: expand farther to match delta.
                fTone = MathUtils.clampDouble(0.0, 100.0, nTone + DELTA * expansionDir)
                // If constraint is not satisfied, try another round.
                if ((fTone - nTone) * expansionDir < DELTA) {
                    // 3rd round: contract nearer to match delta.
                    nTone = MathUtils.clampDouble(0.0, 100.0, fTone - DELTA * expansionDir)
                }
            }

            // Avoids the 50-59 awkward zone.
            if (50 <= nTone && nTone < 60) {
                // If `nearer` is in the awkward zone, move it away, together with `farther`.
                if (expansionDir > 0) {
                    nTone = 60.0
                    fTone = max(fTone, nTone + DELTA * expansionDir)
                } else {
                    nTone = 49.0
                    fTone = min(fTone, nTone + DELTA * expansionDir)
                }
            } else if (50 <= fTone && fTone < 60) {
                // Not required to stay together; fixes just one.
                fTone = if (expansionDir > 0) 60.0 else 49.0
            }

            // Returns `nTone` if this color is `nearer`, otherwise `fTone`.
            return if (amNearer) nTone else fTone
        }

        // Case 2: No contrast pair; just solve for itself.
        var answer = color.tone()
        val bg = color.background?.invoke() ?: return answer // No adjustment for colors with no background.

        val bgTone = getTone(bg)
        val desiredRatio = color.contrast
        if (Contrast.ratioOfTones(bgTone, answer) >= desiredRatio) {
            // Don't "improve" what's good enough.
        } else {
            // Rough improvement.
            answer = foregroundTone(bgTone, desiredRatio)
        }

        if (color.isBackground && 50 <= answer && answer < 60) {
            // Must adjust
            answer = if (Contrast.ratioOfTones(49.0, bgTone) >= desiredRatio) 49.0 else 60.0
        }
        // None of these roles has a second background (only the fixed colors do).
        return answer
    }

    private companion object {
        /** The tone distance between a color and its container. */
        const val DELTA = 10.0

        /** DynamicColor.foregroundTone */
        fun foregroundTone(bgTone: Double, ratio: Double): Double {
            val lighterTone = Contrast.lighterUnsafe(bgTone, ratio)
            val darkerTone = Contrast.darkerUnsafe(bgTone, ratio)
            val lighterRatio = Contrast.ratioOfTones(lighterTone, bgTone)
            val darkerRatio = Contrast.ratioOfTones(darkerTone, bgTone)
            val preferLighter = tonePrefersLightForeground(bgTone)

            return if (preferLighter) {
                val negligibleDifference =
                    abs(lighterRatio - darkerRatio) < 0.1 && lighterRatio < ratio && darkerRatio < ratio
                if (lighterRatio >= ratio || lighterRatio >= darkerRatio || negligibleDifference) {
                    lighterTone
                } else {
                    darkerTone
                }
            } else {
                if (darkerRatio >= ratio || darkerRatio >= lighterRatio) darkerTone else lighterTone
            }
        }

        fun tonePrefersLightForeground(tone: Double): Boolean = Math.round(tone) < 60

        /** ColorSpec2021.findDesiredChromaByTone */
        fun findDesiredChromaByTone(hue: Double, chroma: Double, tone: Double, byDecreasingTone: Boolean): Double {
            var answer = tone

            var closestToChroma = Hct.from(hue, chroma, tone)
            if (closestToChroma.chroma < chroma) {
                var chromaPeak = closestToChroma.chroma
                while (closestToChroma.chroma < chroma) {
                    answer += if (byDecreasingTone) -1.0 else 1.0
                    val potentialSolution = Hct.from(hue, chroma, answer)
                    if (chromaPeak > potentialSolution.chroma) {
                        break
                    }
                    if (abs(potentialSolution.chroma - chroma) < 0.4) {
                        break
                    }

                    val potentialDelta = abs(potentialSolution.chroma - chroma)
                    val currentDelta = abs(closestToChroma.chroma - chroma)
                    if (potentialDelta < currentDelta) {
                        closestToChroma = potentialSolution
                    }
                    chromaPeak = max(chromaPeak, potentialSolution.chroma)
                }
            }

            return answer
        }

        /** DislikeAnalyzer.fixIfDisliked: lightens dark yellow-greens, which people tend to dislike. */
        fun fixIfDisliked(hct: Hct): Hct {
            val huePasses = Math.round(hct.hue) >= 90.0 && Math.round(hct.hue) <= 111.0
            val chromaPasses = Math.round(hct.chroma) > 16.0
            val tonePasses = Math.round(hct.tone) < 65.0
            return if (huePasses && chromaPasses && tonePasses) Hct.from(hct.hue, hct.chroma, 70.0) else hct
        }

        /**
         * TemperatureCache(input).getAnalogousColors(3, 6)[2], the tertiary source of SchemeContent. That list is
         * [allColors[5], input, allColors[1]], so this builds allColors as the original does and returns allColors[1].
         */
        fun analogousColor(input: Hct): Hct {
            val divisions = 6
            val hctsByHue = List(361) { Hct.from(it.toDouble(), input.chroma, input.tone) }
            val tempsByHue = DoubleArray(361) { rawTemperature(hctsByHue[it]) }
            val sortedTemps = (tempsByHue + rawTemperature(input)).sortedArray()
            val coldestTemp = sortedTemps.first()
            val warmestTemp = sortedTemps.last()
            fun relativeTemperature(hue: Int): Double {
                val range = warmestTemp - coldestTemp
                val differenceFromColdest = tempsByHue[hue] - coldestTemp
                if (range == 0.0) {
                    return 0.5
                }
                return differenceFromColdest / range
            }

            val startHue = Math.round(input.hue).toInt()
            var lastTemp = relativeTemperature(startHue)
            val allColors = mutableListOf(startHue)
            var absoluteTotalTempDelta = 0.0
            for (i in 0 until 360) {
                val hue = MathUtils.sanitizeDegreesInt(startHue + i)
                val temp = relativeTemperature(hue)
                val tempDelta = abs(temp - lastTemp)
                lastTemp = temp
                absoluteTotalTempDelta += tempDelta
            }

            var hueAddend = 1
            val tempStep = absoluteTotalTempDelta / divisions.toDouble()
            var totalTempDelta = 0.0
            lastTemp = relativeTemperature(startHue)
            while (allColors.size < divisions) {
                val hue = MathUtils.sanitizeDegreesInt(startHue + hueAddend)
                val temp = relativeTemperature(hue)
                val tempDelta = abs(temp - lastTemp)
                totalTempDelta += tempDelta

                var desiredTotalTempDeltaForIndex = (allColors.size * tempStep)
                var indexSatisfied = totalTempDelta >= desiredTotalTempDeltaForIndex
                var indexAddend = 1
                while (indexSatisfied && allColors.size < divisions) {
                    allColors.add(hue)
                    desiredTotalTempDeltaForIndex = ((allColors.size + indexAddend) * tempStep)
                    indexSatisfied = totalTempDelta >= desiredTotalTempDeltaForIndex
                    indexAddend++
                }
                lastTemp = temp
                hueAddend++

                if (hueAddend > 360) {
                    while (allColors.size < divisions) {
                        allColors.add(hue)
                    }
                    break
                }
            }
            return hctsByHue[allColors[1]]
        }

        fun rawTemperature(color: Hct): Double {
            val lab = ColorUtils.labFromArgb(color.argb)
            val hue = MathUtils.sanitizeDegreesDouble(Math.toDegrees(atan2(lab[2], lab[1])))
            val chroma = hypot(lab[1], lab[2])
            return -0.5 + 0.02 * chroma.pow(1.07) * cos(Math.toRadians(MathUtils.sanitizeDegreesDouble(hue - 50.0)))
        }
    }
}

/** The colors of one hue and chroma at every tone. */
internal class TonalPalette(val hue: Double, val chroma: Double) {
    fun getHct(tone: Double): Hct {
        if (tone == 99.0 && Hct.isYellow(hue)) {
            // tone(99): yellows at T99 are the average of T98 and T100.
            return Hct.fromInt(averageArgb(tone(98), tone(100)))
        }
        return Hct.from(hue, chroma, tone)
    }

    private fun tone(tone: Int): Int = Hct.from(hue, chroma, tone.toDouble()).argb

    private fun averageArgb(argb1: Int, argb2: Int): Int {
        val red1 = (argb1 ushr 16) and 0xff
        val green1 = (argb1 ushr 8) and 0xff
        val blue1 = argb1 and 0xff
        val red2 = (argb2 ushr 16) and 0xff
        val green2 = (argb2 ushr 8) and 0xff
        val blue2 = argb2 and 0xff
        val red = Math.round((red1 + red2) / 2f)
        val green = Math.round((green1 + green2) / 2f)
        val blue = Math.round((blue1 + blue2) / 2f)
        return (255 shl 24) or ((red and 255) shl 16) or ((green and 255) shl 8) or (blue and 255)
    }
}

/** WCAG contrast ratios between tones. */
private object Contrast {
    private const val CONTRAST_RATIO_EPSILON = 0.04
    private const val LUMINANCE_GAMUT_MAP_TOLERANCE = 0.4

    fun ratioOfYs(y1: Double, y2: Double): Double {
        val lighter = max(y1, y2)
        val darker = if (lighter == y2) y1 else y2
        return (lighter + 5.0) / (darker + 5.0)
    }

    fun ratioOfTones(t1: Double, t2: Double): Double = ratioOfYs(ColorUtils.yFromLstar(t1), ColorUtils.yFromLstar(t2))

    fun lighter(tone: Double, ratio: Double): Double {
        if (tone < 0.0 || tone > 100.0) {
            return -1.0
        }
        val darkY = ColorUtils.yFromLstar(tone)
        val lightY = ratio * (darkY + 5.0) - 5.0
        if (lightY < 0.0 || lightY > 100.0) {
            return -1.0
        }
        val realContrast = ratioOfYs(lightY, darkY)
        val delta = abs(realContrast - ratio)
        if (realContrast < ratio && delta > CONTRAST_RATIO_EPSILON) {
            return -1.0
        }
        val returnValue = ColorUtils.lstarFromY(lightY) + LUMINANCE_GAMUT_MAP_TOLERANCE
        if (returnValue < 0 || returnValue > 100) {
            return -1.0
        }
        return returnValue
    }

    fun lighterUnsafe(tone: Double, ratio: Double): Double {
        val lighterSafe = lighter(tone, ratio)
        return if (lighterSafe < 0.0) 100.0 else lighterSafe
    }

    fun darker(tone: Double, ratio: Double): Double {
        if (tone < 0.0 || tone > 100.0) {
            return -1.0
        }
        val lightY = ColorUtils.yFromLstar(tone)
        val darkY = ((lightY + 5.0) / ratio) - 5.0
        if (darkY < 0.0 || darkY > 100.0) {
            return -1.0
        }
        val realContrast = ratioOfYs(lightY, darkY)
        val delta = abs(realContrast - ratio)
        if (realContrast < ratio && delta > CONTRAST_RATIO_EPSILON) {
            return -1.0
        }
        val returnValue = ColorUtils.lstarFromY(darkY) - LUMINANCE_GAMUT_MAP_TOLERANCE
        if (returnValue < 0 || returnValue > 100) {
            return -1.0
        }
        return returnValue
    }

    fun darkerUnsafe(tone: Double, ratio: Double): Double {
        val darkerSafe = darker(tone, ratio)
        return max(0.0, darkerSafe)
    }
}
