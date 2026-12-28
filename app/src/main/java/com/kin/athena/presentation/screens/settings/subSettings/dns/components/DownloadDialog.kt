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

package com.kin.athena.presentation.screens.settings.subSettings.dns.components

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.kin.athena.R
import kotlinx.coroutines.delay
import java.text.NumberFormat
import kotlin.math.roundToInt

/** A list's download: a ring that fills with the percentage in it, then the result in the same place. */
@Composable
fun DownloadDialog(
    title: String,
    isVisible: Boolean,
    downloadState: DownloadState,
    progress: Int = 0,
    stage: String = "",
    onDismiss: () -> Unit,
    onRetry: (() -> Unit)? = null
) {
    if (!isVisible) return

    val colors = MaterialTheme.colorScheme
    Dialog(
        onDismissRequest = { if (downloadState != DownloadState.Downloading) onDismiss() },
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth(0.88f)
                .widthIn(max = 440.dp)
                .background(colors.background, RoundedCornerShape(28.dp))
                .verticalScroll(rememberScrollState())
                .padding(start = 24.dp, end = 24.dp, top = 32.dp, bottom = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            ProgressRing(downloadState, progress)
            Spacer(Modifier.height(24.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                color = colors.onSurface,
                textAlign = TextAlign.Center
            )
            Spacer(Modifier.height(4.dp))
            // Screen readers say the new state when it changes
            Text(
                text = when (downloadState) {
                    DownloadState.Downloading ->
                        stringResource(if (stage == "parsing") R.string.download_processing else R.string.dns_downloading_rules)
                    DownloadState.Success -> stringResource(R.string.download_rules_downloaded)
                    DownloadState.NetworkError -> stringResource(R.string.download_check_internet)
                    DownloadState.Error -> stringResource(R.string.download_error_message)
                },
                style = MaterialTheme.typography.bodyMedium,
                color = colors.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
            )
            if (downloadState == DownloadState.NetworkError || downloadState == DownloadState.Error) {
                Spacer(Modifier.height(24.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    val button = Modifier.weight(1f).heightIn(min = 48.dp)
                    Button(
                        onClick = onDismiss,
                        modifier = button,
                        colors = ButtonDefaults.buttonColors(containerColor = colors.surfaceContainer, contentColor = colors.onSurface)
                    ) { Text(stringResource(R.string.common_cancel), textAlign = TextAlign.Center) }
                    if (onRetry != null) {
                        Button(onClick = onRetry, modifier = button) {
                            Text(stringResource(R.string.common_retry), textAlign = TextAlign.Center)
                        }
                    }
                }
            } else {
                Spacer(Modifier.height(8.dp))
            }
        }
    }

    LaunchedEffect(downloadState) {
        if (downloadState == DownloadState.Success) {
            delay(SUCCESS_MILLIS)
            onDismiss()
        }
    }
}

@Composable
private fun ProgressRing(state: DownloadState, progress: Int) {
    val colors = MaterialTheme.colorScheme
    val failed = state == DownloadState.NetworkError || state == DownloadState.Error
    val shown by animateFloatAsState(
        targetValue = if (state == DownloadState.Success) 1f else progress / 100f,
        animationSpec = tween(400),
        label = "download_progress"
    )
    val fill by animateColorAsState(
        when {
            failed -> colors.errorContainer
            state == DownloadState.Success -> colors.primary
            else -> colors.surfaceContainer
        },
        label = "download_fill"
    )

    Box(modifier = Modifier.size(120.dp), contentAlignment = Alignment.Center) {
        if (!failed) {
            val ring = Modifier.size(120.dp)
            // Until the first bytes, or while the server doesn't say the size, the ring only turns
            if (shown > 0f) {
                CircularProgressIndicator(
                    progress = { shown },
                    modifier = ring,
                    strokeWidth = 8.dp,
                    trackColor = colors.secondaryContainer,
                    strokeCap = StrokeCap.Round
                )
            } else {
                CircularProgressIndicator(
                    modifier = ring, strokeWidth = 8.dp, trackColor = colors.secondaryContainer, strokeCap = StrokeCap.Round
                )
            }
        }
        Box(
            modifier = Modifier.size(92.dp).background(fill, CircleShape),
            contentAlignment = Alignment.Center
        ) {
            AnimatedContent(targetState = state, label = "download_state") { current ->
                when (current) {
                    DownloadState.Downloading -> {
                        val locale = LocalConfiguration.current.locales[0]
                        val percent = remember(locale) { NumberFormat.getPercentInstance(locale) }
                        Text(
                            text = percent.format((shown * 100).roundToInt() / 100.0),
                            style = MaterialTheme.typography.headlineSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.onSurface,
                            maxLines = 1
                        )
                    }
                    DownloadState.Success -> StateIcon(Icons.Rounded.Check, failed = false)
                    DownloadState.NetworkError -> StateIcon(Icons.Rounded.WifiOff, failed = true)
                    DownloadState.Error -> StateIcon(Icons.Rounded.ErrorOutline, failed = true)
                }
            }
        }
    }
}

@Composable
private fun StateIcon(icon: ImageVector, failed: Boolean) {
    Icon(
        imageVector = icon,
        contentDescription = null, // the text below says it
        tint = if (failed) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onPrimary,
        modifier = Modifier.size(44.dp)
    )
}

private const val SUCCESS_MILLIS = 1500L

enum class DownloadState {
    Downloading,
    Success,
    NetworkError,
    Error
}
