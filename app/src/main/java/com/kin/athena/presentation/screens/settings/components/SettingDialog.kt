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

package com.kin.athena.presentation.screens.settings.components

import androidx.compose.foundation.layout.widthIn
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.kin.athena.R
import com.kin.athena.core.utils.extensions.toIpBytes
import com.kin.athena.presentation.components.material.MaterialTextField
import android.view.WindowManager
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.window.DialogWindowProvider

/** A dialog with a form or a question, in the look of [ChoiceDialog] */
@Composable
fun SettingDialog(
    text: String,
    onExit: () -> Unit,
    // False for content that scrolls by itself (a LazyColumn cannot sit in a scrolling column)
    scrollable: Boolean = true,
    content: @Composable () -> Unit
) {
    Dialog(
        onDismissRequest = { onExit() },
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        // The keyboard shrinks the dialog's window, so a focused field can scroll above it instead of being covered
        val window = (LocalView.current.parent as? DialogWindowProvider)?.window
        SideEffect { window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE) }
        Column(
            modifier = Modifier
                .fillMaxWidth(0.88f)
                .widthIn(max = 440.dp)
                .background(
                    color = MaterialTheme.colorScheme.background,
                    shape = RoundedCornerShape(28.dp)
                )
                .padding(start = 20.dp, end = 20.dp, bottom = 12.dp)
                // Scrolls when it does not fit: a large font or display size, landscape, the keyboard
                .then(if (scrollable) Modifier.verticalScroll(rememberScrollState()) else Modifier)
        ) {
            Text(
                text = text,
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.padding(start = 4.dp, end = 4.dp, top = 24.dp, bottom = 16.dp),
            )
            content()
        }
    }
}


/** Asks before something is turned off or, with [isDelete], removed. */
@Composable
fun ConfirmDialog(
    title: String,
    message: String,
    confirm: String,
    onConfirm: () -> Unit,
    onExit: () -> Unit,
    isDelete: Boolean = false
) {
    val colors = MaterialTheme.colorScheme
    SettingDialog(text = title, onExit = onExit) {
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = colors.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp)
        )
        Spacer(modifier = Modifier.height(24.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = onExit,
                modifier = Modifier.weight(1f),
                colors = ButtonDefaults.buttonColors(containerColor = colors.surfaceContainer, contentColor = colors.onSurface)
            ) {
                Text(stringResource(R.string.common_cancel))
            }
            Button(
                onClick = {
                    onConfirm()
                    onExit()
                },
                modifier = Modifier.weight(1f),
                colors = if (isDelete) ButtonDefaults.buttonColors(containerColor = colors.error, contentColor = colors.onError)
                else ButtonDefaults.buttonColors()
            ) {
                Text(confirm)
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
fun IpDialog(
    onExit: () -> Unit,
    textFieldValue: TextFieldValue,
    onValueChange: (TextFieldValue) -> Unit,
    onFinished: () -> Unit,
    allowOnlyIPv4: Boolean = false,
) {
    val context = LocalContext.current

    fun isValidIp(ip: String): Boolean {
        return ip.toIpBytes() != null && !(allowOnlyIPv4 && ':' in ip)
    }

    SettingDialog(
        text = stringResource(R.string.dialog_add_ip),
        onExit = onExit
    ) {
        Column {
            // IP type indicator
            Text(
                text = when {
                    allowOnlyIPv4 -> stringResource(R.string.ip_ipv4_address)
                    else -> stringResource(R.string.ip_address)
                },
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
            )
            Spacer(modifier = Modifier.height(4.dp))
            
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.background(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = RoundedCornerShape(16.dp)
                )
            ) {
                MaterialTextField(
                    modifier = Modifier.fillMaxWidth(),
                    value = textFieldValue,
                    onValueChange = onValueChange,
                    placeholder = when {
                        allowOnlyIPv4 -> "192.168.1.1"
                        else -> stringResource(R.string.ip_enter_hint)
                    },
                    singleLine = true,
                    keyboardType = if (allowOnlyIPv4) KeyboardType.Number else KeyboardType.Text
                )
            }

            Spacer(modifier = Modifier.height(24.dp))
            
            // Bottom buttons
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Button(
                    onClick = onExit,
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainer,
                        contentColor = MaterialTheme.colorScheme.onSurface
                    )
                ) {
                    Text(stringResource(R.string.common_cancel))
                }
                Button(
                    onClick = {
                        if (isValidIp(textFieldValue.text)) {
                            onFinished()
                            onExit()
                        } else {
                            Toast.makeText(
                                context,
                                context.getString(R.string.dialog_invalid_ip),
                                Toast.LENGTH_SHORT
                            ).show()
                        }
                    },
                    modifier = Modifier.weight(1f),
                    enabled = textFieldValue.text.isNotBlank()
                ) {
                    Text(stringResource(R.string.common_done))
                }
            }
            
            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}
