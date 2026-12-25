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

package com.kin.athena.presentation.screens.home.components

import androidx.compose.animation.core.FastOutSlowInEasing
import com.kin.athena.R
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.graphics.vector.rememberVectorPainter
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.PathOperation
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.geometry.Rect
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.Icons
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.util.lerp

enum class NetworkKind { WIFI, CELLULAR }

/**
 * A Wi-Fi or mobile data icon that animates between allowed and blocked: on blocking its parts fade one after another
 * while a slash draws across it, on allowing the slash erases and the parts come back. The first composition shows the
 * state without animating.
 */
@Composable
fun AnimatedNetworkIcon(
    kind: NetworkKind,
    allowed: Boolean,
    tint: Color,
    modifier: Modifier = Modifier,
    size: Dp = 24.dp
) {
    // The app's own icons, drawn part by part: Material's Wi-Fi (wedge, middle arc, outer arc) and the four data bars
    val painter = if (kind == NetworkKind.WIFI) rememberVectorPainter(Icons.Rounded.Wifi)
        else painterResource(R.drawable.ic_net_cellular)
    val parts = if (kind == NetworkKind.WIFI) 3 else 4
    // One progress drives the slash and the parts, so they move at the same speed: 0 allowed, 1 blocked
    val slash by animateFloatAsState(
        targetValue = if (allowed) 0f else 1f,
        animationSpec = tween(SLASH_MS, easing = FastOutSlowInEasing),
        label = "slash"
    )
    // Each part dims while the slash's tip passes over it and lights up again as the tip goes back over it. The tip
    // runs from the upper left to the lower right: across the Wi-Fi from the outer arc to the wedge, across the data
    // icon from the first bar to the last.
    val window = PART_WINDOW_SPAN / parts
    val shown: List<Float> = List(parts) { i ->
        val step = if (kind == NetworkKind.WIFI) parts - 1 - i else i
        val start = step * (1f - window) / (parts - 1)
        1f - ((slash - start) / window).coerceIn(0f, 1f)
    }

    Canvas(
        modifier
            .size(size)
            // Offscreen, so the gap the slash cuts clears only this icon
            .graphicsLayer { compositingStrategy = CompositingStrategy.Offscreen }
    ) {
        val u = this.size.minDimension / 24f
        for (i in 0 until parts) {
            val part = if (kind == NetworkKind.WIFI) wifiPart(i, u) else barPart(i, u)
            clipPath(part) {
                val area = this.size
                with(painter) { draw(area, alpha = lerp(BLOCKED_ALPHA, 1f, shown[i]), colorFilter = ColorFilter.tint(tint)) }
            }
        }
        if (slash > 0f) drawSlash(u, tint, slash)
    }
}

/** Rings around the Wi-Fi icon's tip: 0 the wedge, 1 the middle arc, 2 the outer arc */
private fun wifiPart(i: Int, u: Float): Path {
    val c = Offset(12f * u, 19.6f * u)
    val radii = floatArrayOf(0f, 4.7f, 8.9f, 30f)
    return Path().apply {
        addOval(Rect(c, radii[i + 1] * u))
        if (i > 0) op(this, Path().apply { addOval(Rect(c, radii[i] * u)) }, PathOperation.Difference)
    }
}

/** The column of the data icon's bar [i] (bars at x 3-6, 8-11, 13-16, 18-21) */
private fun barPart(i: Int, u: Float): Path = Path().apply {
    addRect(Rect((2f + i * 5f) * u, 0f, (7f + i * 5f) * u, 24f * u))
}

/** A slash from the upper left to the lower right, [progress] of its length, with a gap cleared around it */
private fun DrawScope.drawSlash(u: Float, tint: Color, progress: Float) {
    val start = Offset(4.5f * u, 4.5f * u)
    val end = Offset(lerp(start.x, 19.5f * u, progress), lerp(start.y, 19.5f * u, progress))
    drawLine(Color.Black, start, end, strokeWidth = 5f * u, cap = StrokeCap.Round, blendMode = BlendMode.Clear)
    drawLine(tint.copy(alpha = tint.alpha * BLOCKED_ALPHA), start, end, strokeWidth = 2.2f * u, cap = StrokeCap.Round)
}

private const val SLASH_MS = 320

/** How much of the slash's travel each part takes to fade, times the number of parts: above 1 they overlap */
private const val PART_WINDOW_SPAN = 1.5f

/** Blocked parts stay this visible, as the app's other blocked icons */
private const val BLOCKED_ALPHA = 0.38f
