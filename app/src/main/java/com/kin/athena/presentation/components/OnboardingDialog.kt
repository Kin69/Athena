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

package com.kin.athena.presentation.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.AbsoluteAlignment
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.kin.athena.R
import kotlin.math.roundToInt
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.Role

@Composable
fun OnboardingOverlay(
    onDismiss: () -> Unit,
    onFirewallClick: () -> Unit = {},
    targetIconPosition: Offset = Offset.Zero // Pass the actual icon position from parent
) {
    val color = MaterialTheme.colorScheme.background
    val density = LocalDensity.current
    var showTutorialDialog by remember { mutableStateOf(true) }
    
    val firewallLabel = stringResource(R.string.home_firewall)
    val cutoutRadius = 24.dp
    val cutoutRadiusPx = with(density) { cutoutRadius.toPx() }
    
    // Use the passed target position or fallback to estimated position
    val cutoutCenter = if (targetIconPosition != Offset.Zero) {
        targetIconPosition
    } else {
        // Fallback estimation for the security icon position
        val statusBarHeight = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
        Offset(
            x = with(density) { 52.dp.toPx() },
            y = with(density) { (statusBarHeight + 38.dp).toPx() }
        )
    }
    
    Box(modifier = Modifier.fillMaxSize()) {
        // Background overlay with cutout
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .clickable(
                    indication = null,
                    interactionSource = remember { MutableInteractionSource() }
                ) {
                    // Absorb clicks - do nothing
                }
                // Only blocks touches: not a control for screen readers
                .clearAndSetSemantics { }
                .graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)
        ) {
            // Draw dark overlay
            drawRect(
                color = Color.Black.copy(alpha = 0.7f),
                size = size
            )
            
            // Clear circular area for the icon
            drawCircle(
                color = Color.Transparent,
                radius = cutoutRadiusPx,
                center = cutoutCenter,
                blendMode = BlendMode.Clear
            )
            
            // Add highlight ring around the cutout
            drawCircle(
                color = color,
                radius = cutoutRadiusPx + with(density) { 4.dp.toPx() },
                center = cutoutCenter,
                style = Stroke(width = with(density) { 2.dp.toPx() })
            )
        }
        
        // Clickable area for the security icon. cutoutCenter is in window coordinates, so it is placed from the
        // absolute top-left: TopStart and offset would both mirror it in right-to-left layouts
        Box(
            modifier = Modifier
                .align(AbsoluteAlignment.TopLeft)
                .absoluteOffset {
                    IntOffset(
                        x = (cutoutCenter.x - cutoutRadiusPx).roundToInt(),
                        y = (cutoutCenter.y - cutoutRadiusPx).roundToInt()
                    )
                }
                .size(cutoutRadius * 2)
                .clickable(
                    indication = null,
                    interactionSource = remember { MutableInteractionSource() },
                    role = Role.Button
                ) {
                    onFirewallClick()
                    onDismiss()
                }
                // Read as the shield it covers, with the hint card's text as its description
                .semantics { contentDescription = firewallLabel }
        )
        
        // Tutorial dialog positioned relative to the cutout
        if (showTutorialDialog) {
            TutorialDialog(
                cutoutCenter = cutoutCenter,
                cutoutRadius = cutoutRadiusPx,
                onDismiss = { showTutorialDialog = false }
            )
        }
    }
}

@Composable
private fun TutorialDialog(
    cutoutCenter: Offset,
    cutoutRadius: Float,
    onDismiss: () -> Unit
) {
    val density = LocalDensity.current
    val spacingFromIconPx = with(density) { 12.dp.toPx() }

    // Beside the icon at window coordinates, on the reading side: right of it in left-to-right layouts, left of it in
    // right-to-left ones (where the icon sits at the right edge), centred on it vertically and kept on screen
    Layout(
        modifier = Modifier.fillMaxSize(),
        content = {
            Card(
                modifier = Modifier.widthIn(max = 250.dp),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surface
                ),
                elevation = CardDefaults.cardElevation(defaultElevation = 8.dp),
                shape = RoundedCornerShape(12.dp)
            ) {
                Box(
                    modifier = Modifier.padding(16.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = stringResource(R.string.onboarding_tap_security),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Start
                    )
                }
            }
        }
    ) { measurables, constraints ->
        val card = measurables.first().measure(constraints.copy(minWidth = 0, minHeight = 0))
        layout(constraints.maxWidth, constraints.maxHeight) {
            val x = if (layoutDirection == LayoutDirection.Rtl) {
                cutoutCenter.x - cutoutRadius - spacingFromIconPx - card.width
            } else {
                cutoutCenter.x + cutoutRadius + spacingFromIconPx
            }
            val y = cutoutCenter.y - card.height / 2f
            card.place(
                x = x.roundToInt().coerceIn(0, maxOf(0, constraints.maxWidth - card.width)),
                y = y.roundToInt().coerceIn(0, maxOf(0, constraints.maxHeight - card.height))
            )
        }
    }
}

// Extension function to get icon position from a composable
@Composable
fun Modifier.onIconPositioned(onPosition: (Offset) -> Unit): Modifier {
    return this.onGloballyPositioned { coordinates ->
        val center = Offset(
            x = coordinates.size.width / 2f,
            y = coordinates.size.height / 2f
        )
        val globalCenter = coordinates.localToWindow(center)
        onPosition(globalCenter)
    }
}