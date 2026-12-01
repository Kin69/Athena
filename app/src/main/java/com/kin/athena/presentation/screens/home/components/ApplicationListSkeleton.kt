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

package com.kin.athena.presentation.screens.home.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.runtime.State
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.res.dimensionResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.unit.dp
import com.kin.athena.R

/**
 * Placeholder rows shaped like the app list's rows, shown on a first start while nothing is stored yet. TalkBack
 * reads the whole block once as "Loading apps" instead of its empty rows.
 */
@Composable
fun ApplicationListSkeleton(rows: Int = 10) {
    val loading = stringResource(id = R.string.home_apps_loading)
    // One clock for every row; the rows read it only while drawing, so the shimmer never recomposes
    val shimmer = rememberInfiniteTransition(label = "skeletonShimmer").animateFloat(
        initialValue = 0f,
        targetValue = 2f,
        animationSpec = infiniteRepeatable(tween(durationMillis = 1400, easing = LinearEasing)),
        label = "skeletonShimmerProgress"
    )
    val base = MaterialTheme.colorScheme.surfaceContainerHigh
    val highlight = MaterialTheme.colorScheme.surfaceContainerHighest

    // The same frame as the list: 12 dp sides, rounded top
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp)
            .clip(RoundedCornerShape(18.dp, 18.dp, 0.dp, 0.dp))
            .clearAndSetSemantics {
                contentDescription = loading
                progressBarRangeInfo = ProgressBarRangeInfo.Indeterminate
                liveRegion = LiveRegionMode.Polite
            }
    ) {
        repeat(rows) { index ->
            val shape = when (index) {
                0 -> RoundedCornerShape(topStart = 32.dp, topEnd = 32.dp)
                rows - 1 -> RoundedCornerShape(bottomStart = 32.dp, bottomEnd = 32.dp)
                else -> RoundedCornerShape(0.dp)
            }
            SkeletonRow(
                modifier = Modifier.clip(shape),
                shimmer = shimmer,
                base = base,
                highlight = highlight,
                // Shorter and longer names, so the rows do not look stamped
                titleFraction = TITLE_FRACTIONS[index % TITLE_FRACTIONS.size]
            )
        }
    }
}

/** The geometry of a real row: 38 dp icon, name and package lines, the Wi-Fi and mobile data buttons. */
@Composable
private fun SkeletonRow(modifier: Modifier, shimmer: State<Float>, base: Color, highlight: Color, titleFraction: Float) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier
            .padding(bottom = dimensionResource(id = R.dimen.card_padding_bottom))
            .clip(RoundedCornerShape(6.dp))
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .padding(horizontal = dimensionResource(id = R.dimen.card_padding_horizontal), vertical = 12.dp)
            .fillMaxWidth()
    ) {
        Box(Modifier.size(38.dp).shimmer(shimmer, base, highlight, CircleShape))
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Box(Modifier.height(27.dp), contentAlignment = Alignment.CenterStart) {
                Box(Modifier.fillMaxWidth(titleFraction).height(12.dp).shimmer(shimmer, base, highlight, RoundedCornerShape(6.dp)))
            }
            Box(Modifier.height(19.dp), contentAlignment = Alignment.CenterStart) {
                Box(Modifier.fillMaxWidth(0.75f).height(9.dp).shimmer(shimmer, base, highlight, RoundedCornerShape(5.dp)))
            }
        }
        repeat(2) {
            Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                Box(Modifier.size(24.dp).shimmer(shimmer, base, highlight, CircleShape))
            }
        }
    }
}

// A soft band moving left to right across each shape; drawn only, nothing is laid out or composed again
private fun Modifier.shimmer(progress: State<Float>, base: Color, highlight: Color, shape: Shape) =
    clip(shape).drawBehind {
        val x = size.width * (progress.value - 0.5f) * 2f
        drawRect(
            Brush.linearGradient(
                colors = listOf(base, highlight, base),
                start = Offset(x - size.width, 0f),
                end = Offset(x + size.width, 0f)
            )
        )
    }

private val TITLE_FRACTIONS = listOf(0.45f, 0.6f, 0.35f, 0.55f, 0.4f, 0.65f)
