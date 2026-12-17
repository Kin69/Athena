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

package com.kin.athena.presentation.screens.settings.subSettings.lock.components

import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Backspace
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavController
import com.kin.athena.R
import com.kin.athena.core.utils.extensions.popUpToTop
import com.kin.athena.presentation.navigation.routes.HomeRoutes
import com.kin.athena.presentation.screens.settings.subSettings.lock.viewModel.LockScreenViewModel
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.LiveRegionMode

private const val PIN_LENGTH = 6

@Composable
fun PasscodeLock(
    settingsViewModel: SettingsViewModel,
    navController: NavController,
    passcodeLockViewModel: LockScreenViewModel = viewModel(),
) {
    val context = LocalContext.current

    BackHandler {
        if (settingsViewModel.settings.value.passcode != null) {
            (context as? ComponentActivity)?.finish()
        } else {
            navController.navigateUp()
        }
    }

    val onDigit: (Int) -> Unit = { number ->
        passcodeLockViewModel.addNumber(settingsViewModel, number) { result ->
            if (result) {
                navController.navigate(HomeRoutes.Home.route) { popUpToTop(navController) }
            }
        }
    }
    val onBackspace = { passcodeLockViewModel.removeNumber() }

    val header: @Composable () -> Unit = {
        val settingUp = settingsViewModel.settings.value.passcode.isNullOrBlank()
        val text = when {
            !settingUp -> stringResource(R.string.lock_enter_password)
            passcodeLockViewModel.confirming.value -> stringResource(R.string.lock_confirm_password)
            else -> stringResource(R.string.lock_setup_password)
        }
        TitleText(text = text)
        PinCodeDisplay(
            pinCode = passcodeLockViewModel.pinCode.value,
            isPinIncorrect = passcodeLockViewModel.isPinIncorrect.value,
            animateError = passcodeLockViewModel.animateError.value
        )
        // A wrong PIN is said in words too, not only by the boxes' red border
        // Announced by screen readers when it appears; empty text keeps its place when there is nothing to say
        Text(
            text = if (passcodeLockViewModel.wrongAttempt.value) stringResource(
                if (settingsViewModel.settings.value.passcode.isNullOrBlank()) R.string.lock_pin_mismatch else R.string.lock_pin_wrong
            ) else "",
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodyMedium,
            minLines = 1,
            modifier = Modifier
                .padding(top = 12.dp)
                .semantics { liveRegion = LiveRegionMode.Polite }
        )
    }

    // The keys shrink on short windows (landscape, split screen, large display size) so the whole pad stays on screen
    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        if (maxWidth > maxHeight) {
            val keyHeight = ((maxHeight - 24.dp) / 4).coerceIn(36.dp, 84.dp)
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 32.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(32.dp)
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) { header() }
                Keypad(Modifier.weight(1f), keyHeight, onDigit, onBackspace)
            }
        } else {
            val keyHeight = ((maxHeight * 0.88f - 170.dp) / 4).coerceIn(40.dp, 84.dp)
            val topSpace = (maxHeight * 0.12f).coerceAtMost(96.dp)
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Spacer(modifier = Modifier.height(topSpace))
                    header()
                }
                Keypad(Modifier.padding(bottom = 24.dp), keyHeight, onDigit, onBackspace)
            }
        }
    }
}

@Composable
fun PinCodeDisplay(pinCode: List<Int>, isPinIncorrect: Boolean, animateError: Boolean) {
    val progress = stringResource(R.string.lock_pin_progress, pinCode.size, PIN_LENGTH)
    // Digits fill from the left in every language, like Android's own PIN screen
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .semantics { contentDescription = progress },
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally)
        ) {
            repeat(PIN_LENGTH) { index ->
                // Up to 55dp each, smaller when six do not fit the width
                Box(
                    modifier = Modifier
                        .weight(1f, fill = false)
                        .widthIn(max = 55.dp)
                        .aspectRatio(1f)
                        .clip(RoundedCornerShape(8.dp))
                        .background(MaterialTheme.colorScheme.surfaceContainer)
                        .border(
                            width = 2.dp,
                            color = getBorderColor(index < pinCode.size, isPinIncorrect, animateError),
                            shape = RoundedCornerShape(8.dp)
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    if (index < pinCode.size) {
                        PinCodeDot()
                    }
                }
            }
        }
    }
}

@Composable
fun PinCodeDot() {
    Box(
        modifier = Modifier
            .size(15.dp)
            .clip(CircleShape)
            .background(MaterialTheme.colorScheme.primary)
    )
}

@Composable
fun getBorderColor(isFilled: Boolean, isPinIncorrect: Boolean, animateError: Boolean): Color {
    val targetColor = if (isPinIncorrect && animateError) MaterialTheme.colorScheme.error else Color.Transparent
    return if (isFilled) {
        animateColorAsState(
            targetValue = targetColor,
            animationSpec = tween(durationMillis = 600), label = ""
        ).value
    } else {
        Color.Transparent
    }
}

/** 1-9 in three rows, then 0 and backspace under the 8 and 9. A keypad keeps its left-to-right order in every language. */
@Composable
private fun Keypad(
    modifier: Modifier,
    keyHeight: Dp,
    onDigit: (Int) -> Unit,
    onBackspace: () -> Unit
) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Column(modifier = modifier.fillMaxWidth()) {
            (1..9).chunked(3).forEach { row ->
                Row(modifier = Modifier.fillMaxWidth()) {
                    row.forEach { number ->
                        NumberButton(Modifier.height(keyHeight).weight(1f), number, onDigit)
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth()) {
                Spacer(modifier = Modifier.weight(1f))
                NumberButton(Modifier.height(keyHeight).weight(1f), 0, onDigit)
                val backspace = stringResource(R.string.common_delete)
                Box(
                    modifier = Modifier
                        .height(keyHeight)
                        .weight(1f)
                        .clip(RoundedCornerShape(50))
                        .clickable(role = Role.Button, onClickLabel = backspace, onClick = onBackspace),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.Backspace,
                        contentDescription = backspace,
                        modifier = Modifier.size(32.dp),
                        tint = MaterialTheme.colorScheme.outline
                    )
                }
            }
        }
    }
}

@Composable
fun NumberButton(
    modifier: Modifier = Modifier,
    number: Int,
    onClick: (Int) -> Unit
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .clickable(role = Role.Button) { onClick(number) },
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = number.toString(),
            textAlign = TextAlign.Center,
            fontWeight = FontWeight.Bold,
            fontSize = 28.sp
        )
    }
}
