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

import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockClock
import androidx.compose.material.icons.rounded.NoEncryption
import androidx.compose.material.icons.rounded.NoPhotography
import androidx.compose.material.icons.rounded.SmartButton
import androidx.compose.material.icons.rounded.Upload
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.material3.MaterialTheme
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.rounded.Pattern
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Pin
import com.kin.athena.presentation.theme.isLight
import com.kin.athena.presentation.components.CircleWrapper
import com.kin.athena.presentation.screens.settings.components.ConfirmDialog
import com.kin.athena.presentation.screens.settings.components.ChoiceRow
import com.kin.athena.presentation.screens.settings.components.ChoiceDialog
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material.icons.Icons
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.navigation.NavController
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.extensions.isFingerprintSupported
import com.kin.athena.core.utils.extensions.safeNavigate
import com.kin.athena.presentation.navigation.routes.HomeRoutes
import com.kin.athena.presentation.navigation.routes.SettingRoutes
import com.kin.athena.presentation.screens.settings.components.IconType
import com.kin.athena.presentation.screens.settings.components.SettingType
import com.kin.athena.presentation.screens.settings.components.SettingsBox
import com.kin.athena.presentation.screens.settings.components.SettingsScaffold
import com.kin.athena.presentation.screens.settings.components.settingsContainer
import com.kin.athena.presentation.screens.settings.subSettings.lock.components.ActionType
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel
import com.kin.athena.domain.manager.BackupManager
import com.kin.athena.domain.manager.BackupReadException
import com.kin.athena.di.BackupManagerEntryPoint
import dagger.hilt.android.EntryPointAccessors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import com.kin.athena.domain.model.hasAppLock
import android.content.ActivityNotFoundException
import androidx.compose.runtime.saveable.rememberSaveable

@Composable
fun PrivacyScreen(
    navController: NavController,
    settings: SettingsViewModel,
) {
    val context = LocalContext.current
    val backupManager: BackupManager = EntryPointAccessors.fromApplication(
        context.applicationContext,
        BackupManagerEntryPoint::class.java
    ).backupManager()
    val scope = rememberCoroutineScope()

    // Saved across a rotation and while the file picker is open, which can recreate this activity: the import or export
    // then still uses what the user chose
    var showExportDialog by rememberSaveable { mutableStateOf(false) }
    var showImportDialog by rememberSaveable { mutableStateOf(false) }
    var exportOptions by rememberSaveable { mutableStateOf(BackupOptions()) }
    var importOptions by rememberSaveable { mutableStateOf(BackupOptions()) }

    // Export backup launcher
    val exportBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        uri?.let {
            scope.launch {
                try {
                    context.contentResolver.openOutputStream(it)?.use { outputStream ->
                        backupManager.exportBackup(
                            outputStream = outputStream,
                            settings = settings.settings.value,
                            includeSettings = exportOptions.includeSettings,
                            includeDomains = exportOptions.includeDomains,
                            includeBlocklists = exportOptions.includeBlocklists,
                            includeApplications = exportOptions.includeApplications
                        ).onSuccess {
                            withContext(Dispatchers.Main) {
                                Toast.makeText(context, context.getString(R.string.backup_export_success), Toast.LENGTH_SHORT).show()
                            }
                        }.onFailure { error ->
                            withContext(Dispatchers.Main) {
                                Toast.makeText(context, context.getString(R.string.backup_export_failed, error.message), Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                } catch (e: Exception) {
                    Logger.debug(e) { "[Backup] Export to the chosen file failed" }
                    withContext(Dispatchers.Main) {
                        Toast.makeText(context, context.getString(R.string.backup_export_failed, e.message), Toast.LENGTH_LONG).show()
                    }
                }
            }
        }
    }

    // Import backup launcher: reads and checks the whole file first, then restores it onto the current state
    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri?.let {
            scope.launch {
                val options = importOptions
                backupManager.readBackup(
                    uri = it,
                    restoreSettings = options.includeSettings,
                    restoreDomains = options.includeDomains,
                    restoreBlocklists = options.includeBlocklists,
                    restoreApplications = options.includeApplications
                ).fold(
                    onSuccess = { content ->
                        // Not cut off halfway when the user leaves this screen
                        withContext(NonCancellable) {
                            backupManager.restore(content) { patch -> settings.restore(patch) }
                        }.onSuccess { result ->
                            val skipped = listOfNotNull(
                                result.invalidDomains.takeIf { it > 0 }?.let {
                                    context.resources.getQuantityString(R.plurals.backup_import_invalid_domains, it, it)
                                },
                                result.appsNotInstalled.takeIf { it > 0 }?.let {
                                    context.resources.getQuantityString(R.plurals.backup_import_apps_not_installed, it, it)
                                }
                            )
                            val message = (listOf(context.getString(R.string.backup_import_success)) + skipped).joinToString(" ")
                            Toast.makeText(context, message, if (skipped.isEmpty()) Toast.LENGTH_SHORT else Toast.LENGTH_LONG).show()
                        }.onFailure { error ->
                            Toast.makeText(context, context.getString(R.string.backup_import_failed, error.message), Toast.LENGTH_LONG).show()
                        }
                    },
                    onFailure = { error ->
                        val reason = when ((error as? BackupReadException)?.reason) {
                            BackupReadException.Reason.TOO_LARGE ->
                                context.getString(R.string.backup_import_too_large, (BackupManager.MAX_BACKUP_BYTES / (1024 * 1024)).toInt())
                            BackupReadException.Reason.NOT_A_BACKUP -> context.getString(R.string.backup_import_not_backup)
                            BackupReadException.Reason.UNREADABLE, null -> context.getString(R.string.backup_import_unreadable)
                        }
                        Toast.makeText(context, context.getString(R.string.backup_import_failed, reason), Toast.LENGTH_LONG).show()
                    }
                )
            }
        }
    }
    SettingsScaffold(
        settings = settings,
        title = stringResource(id = R.string.settings_privacy),
        onBackNavClicked = { navController.navigateUp() }
    ) {
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.privacy_screen_protection),
                description = stringResource(id = R.string.privacy_screen_protection_desc),
                icon = IconType.VectorIcon(Icons.Rounded.NoPhotography),
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.screenProtection,
                onSwitchEnabled = { settings.update(settings.settings.value.copy(screenProtection = it)) },
            )
            SettingsBox(
                title = stringResource(id = R.string.privacy_app_lock),
                description = stringResource(id = R.string.privacy_app_lock_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Lock),
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    OnLockClicked(onExit = { onExit() }, navController = navController, settings = settings)
                },
            )
            SettingsBox(
                isEnabled = settings.settings.value.hasAppLock(),
                title = stringResource(id = R.string.privacy_lock_on_resume),
                description = stringResource(id = R.string.privacy_lock_on_resume_desc),
                icon = IconType.VectorIcon(Icons.Rounded.LockClock),
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.lockImmediately,
                onSwitchEnabled = { settings.update(settings.settings.value.copy(lockImmediately = it)) },
            )
        }
        // Only with an app lock: without one the notification always shows its buttons
        if (settings.settings.value.hasAppLock()) settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.privacy_notification_buttons),
                description = stringResource(id = R.string.privacy_notification_buttons_desc),
                icon = IconType.VectorIcon(Icons.Rounded.SmartButton),
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.notificationButtonsWhenLocked,
                onSwitchEnabled = { settings.update(settings.settings.value.copy(notificationButtonsWhenLocked = it)) },
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.privacy_block_port_80),
                description = stringResource(id = R.string.privacy_block_port_80_desc),
                icon = IconType.VectorIcon(Icons.Rounded.NoEncryption),
                actionType = SettingType.SWITCH,
                variable = settings.settings.value.blockPort80,
                onSwitchEnabled = { settings.update(settings.settings.value.copy(blockPort80 = it)) },
            )
        }
        settingsContainer {
            SettingsBox(
                title = stringResource(id = R.string.backup_export),
                description = stringResource(id = R.string.backup_export_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Upload),
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    showExportDialog = true
                    onExit()
                }
            )
            SettingsBox(
                title = stringResource(id = R.string.backup_import),
                description = stringResource(id = R.string.backup_import_desc),
                icon = IconType.VectorIcon(Icons.Rounded.Download),
                actionType = SettingType.CUSTOM,
                customAction = { onExit ->
                    showImportDialog = true
                    onExit()
                }
            )
        }
    }

    // Show export selection dialog
    if (showExportDialog) {
        BackupSelectionDialog(
            title = stringResource(id = R.string.backup_export),
            onDismiss = { showExportDialog = false },
            onConfirm = { options ->
                exportOptions = options
                val dateFormat = SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", Locale.getDefault())
                val fileName = "athena_backup_${dateFormat.format(Date())}.json"
                // No file picker on this phone (DocumentsUI removed or turned off)
                try {
                    exportBackupLauncher.launch(fileName)
                } catch (e: ActivityNotFoundException) {
                    Toast.makeText(context, context.getString(R.string.error_no_file_picker), Toast.LENGTH_LONG).show()
                }
            }
        )
    }

    // Show import selection dialog
    if (showImportDialog) {
        BackupSelectionDialog(
            title = stringResource(id = R.string.backup_import),
            onDismiss = { showImportDialog = false },
            onConfirm = { options ->
                importOptions = options
                try {
                    importBackupLauncher.launch(arrayOf("application/json"))
                } catch (e: ActivityNotFoundException) {
                    Toast.makeText(context, context.getString(R.string.error_no_file_picker), Toast.LENGTH_LONG).show()
                }
            }
        )
    }
}

@Composable
private fun OnLockClicked(
    settings: SettingsViewModel,
    onExit: () -> Unit,
    navController: NavController
) {
    val context = LocalContext.current
    // The lock to turn off, waiting for the user to confirm
    var pendingOff by remember { mutableStateOf<ActionType?>(null) }

    fun turnOff(type: ActionType) {
        val current = settings.settings.value
        settings.update(
            when (type) {
                ActionType.PASSCODE -> current.copy(passcode = null, defaultRoute = HomeRoutes.Home.route)
                ActionType.FINGERPRINT -> current.copy(fingerprint = false, defaultRoute = HomeRoutes.Home.route)
                ActionType.PATTERN -> current.copy(pattern = null, defaultRoute = HomeRoutes.Home.route)
            }
        )
    }

    pendingOff?.let { type ->
        ConfirmDialog(
            title = stringResource(R.string.privacy_lock_off_title),
            message = stringResource(R.string.privacy_lock_off_message),
            confirm = stringResource(R.string.common_disable),
            onConfirm = { turnOff(type) },
            onExit = onExit
        )
        return
    }

    @Composable
    fun LockRow(type: ActionType, icon: ImageVector, title: Int, setUp: Int, isOn: Boolean) {
        ChoiceRow(
            title = stringResource(title),
            subtitle = stringResource(if (isOn) R.string.privacy_lock_on else setUp),
            selected = isOn,
            multiple = true,
            leading = {
                val colors = MaterialTheme.colorScheme
                CircleWrapper(
                    color = if (colors.isLight && !isOn) colors.secondaryContainer else colors.background,
                    size = 12.dp
                ) {
                    // The title says which lock it is
                    Icon(icon, contentDescription = null, tint = colors.primary, modifier = Modifier.size(24.dp))
                }
            },
            onClick = {
                if (isOn) {
                    pendingOff = type
                } else {
                    onExit()
                    navController.safeNavigate(SettingRoutes.LockScreen.createRoute(type))
                }
            }
        )
    }

    val current = settings.settings.value
    ChoiceDialog(title = stringResource(R.string.privacy_app_lock), onExit = onExit) {
        item {
            LockRow(
                ActionType.PASSCODE, Icons.Rounded.Pin, R.string.privacy_passcode, R.string.privacy_authorize_passcode,
                isOn = !current.passcode.isNullOrBlank()
            )
        }
        if (context.isFingerprintSupported()) {
            item {
                LockRow(
                    ActionType.FINGERPRINT, Icons.Rounded.Fingerprint, R.string.lock_fingerprint, R.string.privacy_authorize_fingerprint,
                    isOn = current.fingerprint
                )
            }
        }
        item {
            LockRow(
                ActionType.PATTERN, Icons.Rounded.Pattern, R.string.privacy_pattern, R.string.privacy_authorize_pattern,
                isOn = !current.pattern.isNullOrBlank()
            )
        }
    }
}
