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

package com.kin.athena.presentation.screens.settings.subSettings.privacy

import android.os.Parcelable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.ListAlt
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import com.kin.athena.R
import com.kin.athena.presentation.screens.settings.components.ChoiceDialog
import com.kin.athena.presentation.screens.settings.components.ChoiceRow
import kotlinx.parcelize.Parcelize

// Parcelable, so a choice outlives a rotation and the file picker (rememberSaveable)
@Parcelize
data class BackupOptions(
    val includeSettings: Boolean = true,
    val includeDomains: Boolean = true,
    val includeBlocklists: Boolean = true,
    val includeApplications: Boolean = true
) : Parcelable

/**
 * What an export writes or an import restores, in the settings' dialog style: each part a row that is tinted with a
 * tick while it is included. Confirm needs at least one part.
 */
@Composable
fun BackupSelectionDialog(
    title: String,
    onDismiss: () -> Unit,
    onConfirm: (BackupOptions) -> Unit
) {
    var options by rememberSaveable { mutableStateOf(BackupOptions()) }
    val anyIncluded = options.includeSettings || options.includeDomains || options.includeBlocklists || options.includeApplications

    ChoiceDialog(
        title = title,
        onExit = onDismiss,
        description = stringResource(id = R.string.backup_selection_description),
        buttons = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(id = R.string.common_cancel))
            }
            Button(
                enabled = anyIncluded,
                onClick = {
                    onConfirm(options)
                    onDismiss()
                }
            ) {
                Text(stringResource(id = R.string.common_confirm))
            }
        }
    ) {
        item {
            BackupPart(Icons.Rounded.Settings, stringResource(id = R.string.backup_option_settings), options.includeSettings) {
                options = options.copy(includeSettings = !options.includeSettings)
            }
        }
        item {
            BackupPart(Icons.Rounded.Block, stringResource(id = R.string.backup_option_domains), options.includeDomains) {
                options = options.copy(includeDomains = !options.includeDomains)
            }
        }
        item {
            BackupPart(Icons.Rounded.ListAlt, stringResource(id = R.string.backup_option_blocklists), options.includeBlocklists) {
                options = options.copy(includeBlocklists = !options.includeBlocklists)
            }
        }
        item {
            BackupPart(Icons.Rounded.Apps, stringResource(id = R.string.backup_option_applications), options.includeApplications) {
                options = options.copy(includeApplications = !options.includeApplications)
            }
        }
    }
}

/** One part of the backup: a checkbox for screen readers, with its name and whether it is included */
@Composable
private fun BackupPart(icon: ImageVector, label: String, included: Boolean, onToggle: () -> Unit) {
    ChoiceRow(
        title = label,
        subtitle = null,
        selected = included,
        onClick = onToggle,
        multiple = true,
        leading = {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (included) MaterialTheme.colorScheme.onSecondaryContainer else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    )
}
