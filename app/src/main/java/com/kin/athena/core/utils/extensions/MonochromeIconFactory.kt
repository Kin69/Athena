/*
 * Copyright (C) 2024 The Android Open Source Project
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
 *
 * Ported from AOSP frameworks/libs/systemui, iconloaderlib, MonochromeIconFactory.java and the legacy icon wrapping
 * of BaseIconFactory.kt, branch android17-qpr2-release, commit 0299634ef3abacd2110085a93bbd5ae8752c3950:
 * https://android.googlesource.com/platform/frameworks/libs/systemui/+/0299634ef3abacd2110085a93bbd5ae8752c3950/iconloaderlib/src/com/android/launcher3/icons/MonochromeIconFactory.java
 *
 * Modifications: works on an ARGB pixel array instead of an ALPHA_8 bitmap, runs on every API level Athena supports,
 * and makes the icon's background transparent (it is inverted when lighter than the symbol, then subtracted), as
 * Athena draws themed icons without the background Launcher3 puts behind them. Faint marks only the background layer
 * drew are removed too when the foreground layer has a symbol of its own.
 */

package com.kin.athena.core.utils.extensions

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.drawable.AdaptiveIconDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import kotlin.math.roundToInt
import kotlin.math.sqrt

/**
 * Makes a monochrome icon, as an adaptive icon's monochrome layer has, from any app icon: Launcher3's "themed icons for
 * all apps". The icon is flattened over black, its grey levels become the alpha of a white symbol, stretched to the
 * full range and pushed away from the middle, and its background is made transparent.
 */
object MonochromeIconFactory {

    /**
     * A white symbol on a transparent [layerPx] x [layerPx] bitmap, framed as an adaptive icon layer (108 dp, the
     * visible part in its middle 72 dp), so it is drawn like a real monochrome layer. Null if the icon has no symbol
     * that stands out from its background.
     */
    fun create(icon: Drawable, layerPx: Int): Bitmap? {
        if (layerPx <= 0) return null
        val bitmap = Bitmap.createBitmap(layerPx, layerPx, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        canvas.drawColor(Color.BLACK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && icon is AdaptiveIconDrawable) {
            icon.background?.drawInto(canvas, 0, 0, layerPx, layerPx)
            icon.foreground?.drawInto(canvas, 0, 0, layerPx, layerPx)
        } else {
            // A legacy icon: on white and shrunk, as Launcher3 wraps it into an adaptive icon
            canvas.drawColor(Color.WHITE)
            icon.drawInto(canvas, layerPx, LEGACY_ICON_SCALE)
        }

        val pixels = IntArray(layerPx * layerPx)
        bitmap.getPixels(pixels, 0, layerPx, 0, 0, layerPx, layerPx)
        val alpha = IntArray(pixels.size)
        for (i in pixels.indices) {
            val p = pixels[i]
            alpha[i] = (((p shr 16) and 0xFF) + ((p shr 8) and 0xFF) + (p and 0xFF)) / 3
        }
        if (!increaseContrast(alpha)) return null
        if (!removeBackground(alpha, layerPx)) return null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && icon is AdaptiveIconDrawable) {
            icon.foreground?.let { keepForeground(alpha, it, layerPx) }
        }
        if (!hasVisibleSymbol(alpha, layerPx)) return null

        for (i in alpha.indices) pixels[i] = (alpha[i] shl 24) or 0xFFFFFF
        bitmap.setPixels(pixels, 0, layerPx, 0, 0, layerPx, layerPx)
        return bitmap
    }

    /** MonochromeIconFactory.generateMono: false if every pixel has the same level */
    private fun increaseContrast(alpha: IntArray): Boolean {
        var min = 0xFF
        var max = 0
        for (a in alpha) {
            if (a < min) min = a
            if (a > max) max = a
        }
        if (min >= max) return false
        val range = (max - min).toFloat()
        for (i in alpha.indices) {
            // Stretched to the full range
            val p = ((alpha[i] - min) * 0xFF / range).roundToInt()
            // Then pushed away from the middle
            val p2 = if (p > 128) {
                255 - ((1 - (p - 128) / 128.0) * (255 - p)).toInt()
            } else {
                ((1 - (128 - p) / 128.0) * p).toInt()
            }
            alpha[i] = p2.coerceIn(0, 255)
        }
        return true
    }

    /**
     * Makes the background transparent: its level is taken from a ring just inside the visible circle, outside the
     * safe zone a symbol stays in. A background lighter than the symbol is inverted first. False if nothing would be left.
     */
    private fun removeBackground(alpha: IntArray, size: Int): Boolean {
        val center = (size - 1) / 2f
        val inner = size * RING_INNER
        val outer = size * RING_OUTER
        val counts = IntArray(256)
        var total = 0
        for (y in 0 until size) {
            val dy = y - center
            for (x in 0 until size) {
                val dx = x - center
                val distance = sqrt(dx * dx + dy * dy)
                if (distance in inner..outer) {
                    counts[alpha[y * size + x]]++
                    total++
                }
            }
        }
        if (total == 0) return false
        val invert = counts.level(total, 0.5f) > 127
        // Its lighter part, so a gradient goes too
        val background = if (invert) 255 - counts.level(total, 1 - BACKGROUND_SHARE) else counts.level(total, BACKGROUND_SHARE)
        if (invert) for (i in alpha.indices) alpha[i] = 255 - alpha[i]
        if (background >= 255 - MIN_SYMBOL_LEVEL) return false
        val range = 255f - background
        for (i in alpha.indices) {
            alpha[i] = ((alpha[i] - background) * 255 / range).roundToInt().coerceIn(0, 255)
        }
        return true
    }

    /** Whether enough of a symbol is left in the circle that is shown of the layer */
    private fun hasVisibleSymbol(alpha: IntArray, size: Int): Boolean {
        val center = (size - 1) / 2f
        val radius = size * RING_OUTER
        var shown = 0
        var visible = 0
        for (y in 0 until size) {
            val dy = y - center
            for (x in 0 until size) {
                val dx = x - center
                if (dx * dx + dy * dy > radius * radius) continue
                shown++
                if (alpha[y * size + x] >= MIN_SYMBOL_LEVEL) visible++
            }
        }
        return visible > shown * MIN_SYMBOL_SHARE
    }

    /**
     * Removes faint marks only the background layer drew, such as the grid lines behind the default Android icon's
     * robot, when [foreground] has a symbol of its own. Strong ones stay: some icons have a part of their symbol there.
     */
    private fun keepForeground(alpha: IntArray, foreground: Drawable, size: Int) {
        if (!foreground.isSymbol()) return
        val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        foreground.drawInto(Canvas(bitmap), 0, 0, size, size)
        val pixels = IntArray(size * size)
        bitmap.getPixels(pixels, 0, size, 0, 0, size, size)
        bitmap.recycle()
        for (i in alpha.indices) if (pixels[i] ushr 24 == 0 && alpha[i] < FAINT_LEVEL) alpha[i] = 0
    }

    /** The lowest level at or below which [share] of the [total] pixels counted in this histogram are */
    private fun IntArray.level(total: Int, share: Float): Int {
        var seen = 0
        for (level in indices) {
            seen += this[level]
            if (seen >= total * share) return level
        }
        return lastIndex
    }

    private fun Drawable.drawInto(canvas: Canvas, left: Int, top: Int, right: Int, bottom: Int) {
        setBounds(left, top, right, bottom)
        draw(canvas)
    }

    /** BaseIconFactory.wrapIntoSquareDrawable: centred, [scale] of [size] on its longer side, keeping its aspect */
    private fun Drawable.drawInto(canvas: Canvas, size: Int, scale: Float) {
        val w = intrinsicWidth.toFloat()
        val h = intrinsicHeight.toFloat()
        var scaleX = scale
        var scaleY = scale
        if (h > w && w > 0) scaleX *= w / h else if (w > h && h > 0) scaleY *= h / w
        val insetX = (size * (1 - scaleX) / 2).roundToInt()
        val insetY = (size * (1 - scaleY) / 2).roundToInt()
        drawInto(canvas, insetX, insetY, size - insetX, size - insetY)
    }

    // AdaptiveIconDrawable.getExtraInsetFraction(), not on Android 7
    private const val EXTRA_INSET_FRACTION = 0.25f

    // BaseIconFactory.LEGACY_ICON_SCALE: a legacy icon's share of the layer
    private val LEGACY_ICON_SCALE = sqrt(375.0 / 576).toFloat() * .7f * (1f / (1 + 2 * EXTRA_INSET_FRACTION))

    // The ring between the 66 dp safe zone of the 108 dp layer and the edge of what Athena shows of it (1 / 1.4), as a
    // share of its size
    private const val RING_INNER = 33f / 108
    private const val RING_OUTER = 38.5f / 108

    // The share of the ring at or below the background's level
    private const val BACKGROUND_SHARE = 0.9f

    // A symbol needs this level in at least this share of the shown circle
    private const val MIN_SYMBOL_LEVEL = 32
    private const val MIN_SYMBOL_SHARE = 0.005f

    // Marks of the background layer below this level are not a part of the symbol
    private const val FAINT_LEVEL = 128
}
