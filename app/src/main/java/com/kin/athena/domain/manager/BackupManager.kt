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

package com.kin.athena.domain.manager

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.kin.athena.core.logging.Logger
import com.kin.athena.di.firewall.RulesModule
import com.kin.athena.domain.model.*
import com.kin.athena.domain.repository.CustomDomainRepository
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.presentation.config
import com.kin.athena.presentation.screens.settings.subSettings.dns.AutoUpdateManager
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.Configuration
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.HostFile
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.HostState
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabaseUpdateWorker
import com.kin.athena.service.utils.manager.FirewallManager
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromStream
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import javax.inject.Inject
import javax.inject.Singleton

/** What [BackupManager.readBackup] found in a file and [BackupManager.restore] writes. Only entries that passed the checks. */
class BackupContent internal constructor(
    // Null when the settings are not restored: not chosen, or the export left them out
    val settings: SettingsBackup?,
    val customDomains: List<CustomDomainBackup>,
    val customBlocklists: List<CustomBlocklistBackup>,
    val applications: List<ApplicationBackup>,
    // Custom domains left out: not a valid domain, or a regex that is invalid or too slow
    val invalidDomains: Int
)

/** Why a file cannot be imported. Nothing was changed. */
class BackupReadException(val reason: Reason, cause: Throwable? = null) : Exception(reason.name, cause) {
    enum class Reason { TOO_LARGE, NOT_A_BACKUP, UNREADABLE }
}

data class RestoreResult(val invalidDomains: Int, val appsNotInstalled: Int)

@Singleton
class BackupManager @Inject constructor(
    @ApplicationContext private val context: Context,
    private val customDomainRepository: CustomDomainRepository,
    private val applicationUseCases: ApplicationUseCases,
    private val firewallManager: FirewallManager,
    @RulesModule.ApplicationScope private val externalScope: CoroutineScope
) {
    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
        // Every field is written, so a reader never has to guess what a missing one meant
        encodeDefaults = true
    }

    suspend fun exportBackup(
        outputStream: OutputStream,
        settings: Settings,
        includeSettings: Boolean = true,
        includeDomains: Boolean = true,
        includeBlocklists: Boolean = true,
        includeApplications: Boolean = true
    ): Result<Unit> {
        Logger.debug {
            "[Backup] Export started settings=$includeSettings domains=$includeDomains " +
                "blocklists=$includeBlocklists apps=$includeApplications"
        }
        return try {
            // Collect settings. Without them the file still has placeholders, which older versions require.
            val settingsBackup = if (includeSettings) {
                SettingsBackup(
                    automaticTheme = settings.automaticTheme,
                    darkTheme = settings.darkTheme,
                    useDynamicIcons = settings.useDynamicIcons,
                    dynamicTheme = settings.dynamicTheme,
                    amoledTheme = settings.amoledTheme,
                    customColor = settings.customColor,
                    screenProtection = settings.screenProtection,
                    blockPort80 = settings.blockPort80,
                    logs = settings.logs,
                    showSystemPackages = settings.showSystemPackages,
                    showOfflinePackages = settings.showOfflinePackages,
                    wiFiDefault = settings.wiFiDefault,
                    cellularDefault = settings.cellularDefault,
                    startOnBoot = settings.startOnBoot,
                    allowLocal = settings.allowLocal,
                    blockWifiWhenScreenOff = settings.blockWifiWhenScreenOff,
                    blockCellularWhenScreenOff = settings.blockCellularWhenScreenOff,
                    permanentNotification = settings.permanentNotification,
                    networkSpeedMonitor = settings.networkSpeedMonitor,
                    sendNotificationOnInstall = settings.sendNotificationOnInstall,
                    malwareProtection = settings.malwareProtection,
                    adBlocker = settings.adBlocker,
                    trackerProtection = settings.trackerProtection,
                    autoUpdateInterval = settings.autoUpdateInterval,
                    useNetworkDnsOnCaptivePortal = settings.useNetworkDnsOnCaptivePortal,
                    useNetworkDns = settings.useNetworkDns,
                    allowIpv6 = settings.allowIpv6,
                    dnsServer1 = settings.dnsServer1,
                    dnsServer2 = settings.dnsServer2,
                    dnsServer1v6 = settings.dnsServer1v6,
                    dnsServer2v6 = settings.dnsServer2v6,
                    autoUpdateEnabled = settings.autoUpdateEnabled
                )
            } else {
                SETTINGS_NOT_INCLUDED
            }

            // Collect custom domains
            val customDomains = if (includeDomains) {
                val allowlist = customDomainRepository.getAllowlistDomains().first()
                val blocklist = customDomainRepository.getBlocklistDomains().first()
                (allowlist + blocklist).map {
                    CustomDomainBackup(
                        domain = it.domain,
                        description = it.description,
                        isRegex = it.isRegex,
                        isAllowlist = it.isAllowlist,
                        isEnabled = it.isEnabled
                    )
                }
            } else {
                emptyList()
            }

            // Collect custom blocklists
            val customBlocklists = if (includeBlocklists) {
                val configuration = Configuration.load()
                configuration.hosts.items.map {
                    CustomBlocklistBackup(
                        title = it.title,
                        url = it.data,
                        state = it.state.name
                    )
                }
            } else {
                emptyList()
            }

            // Collect application rules
            val applications = if (includeApplications) {
                applicationUseCases.getApplications.execute().fold(
                    ifSuccess = { apps ->
                        apps.map {
                            ApplicationBackup(
                                packageID = it.packageID,
                                internetAccess = it.internetAccess,
                                cellularAccess = it.cellularAccess,
                                bypassVpn = it.bypassVpn,
                                isPinned = it.isPinned
                            )
                        }
                    },
                    ifFailure = { error ->
                        Logger.debug { "[Backup] Cannot load application rules for export: ${error.message}" }
                        emptyList()
                    }
                )
            } else {
                emptyList()
            }

            // Create backup data
            val backupData = BackupData(
                settings = settingsBackup,
                customDomains = customDomains,
                customBlocklists = customBlocklists,
                applications = applications,
                settingsIncluded = includeSettings
            )

            // Write to output stream
            val jsonString = json.encodeToString(backupData)
            outputStream.write(jsonString.toByteArray())
            outputStream.flush()

            Logger.info("Backup exported successfully")
            Logger.debug {
                "[Backup] Exported domains=${customDomains.size} blocklists=${customBlocklists.size} " +
                    "apps=${applications.size} bytes=${jsonString.length}"
            }
            Result.success(Unit)
        } catch (e: Exception) {
            Logger.error("Failed to export backup", e)
            Result.failure(e)
        }
    }

    /**
     * Reads and checks the whole file at [uri] and changes nothing. Fails with [BackupReadException] when the file is too
     * large, not a backup or unreadable. Entries that fail their check are left out of the result.
     */
    suspend fun readBackup(
        uri: Uri,
        restoreSettings: Boolean,
        restoreDomains: Boolean,
        restoreBlocklists: Boolean,
        restoreApplications: Boolean
    ): Result<BackupContent> = withContext(Dispatchers.IO) {
        try {
            val size = fileSize(uri)
            if (size != null && size > MAX_BACKUP_BYTES) throw BackupReadException(BackupReadException.Reason.TOO_LARGE)
            val data = context.contentResolver.openInputStream(uri)?.use { decode(it) }
                ?: throw BackupReadException(BackupReadException.Reason.UNREADABLE)
            Logger.debug {
                "[Backup] Read size=$size settingsIncluded=${data.settingsIncluded} domains=${data.customDomains.size} " +
                    "blocklists=${data.customBlocklists.size} apps=${data.applications.size}; restoring settings=$restoreSettings " +
                    "domains=$restoreDomains blocklists=$restoreBlocklists apps=$restoreApplications"
            }
            Result.success(check(data, restoreSettings, restoreDomains, restoreBlocklists, restoreApplications))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            failed(
                when {
                    e is BackupReadException -> e.reason
                    e.causes().any { it is TooLargeException } -> BackupReadException.Reason.TOO_LARGE
                    e is IOException || e is SecurityException -> BackupReadException.Reason.UNREADABLE
                    else -> BackupReadException.Reason.NOT_A_BACKUP
                },
                e
            )
        } catch (e: OutOfMemoryError) {
            failed(BackupReadException.Reason.TOO_LARGE, e)
        } catch (e: StackOverflowError) {
            // Nesting deeper than any backup has
            failed(BackupReadException.Reason.NOT_A_BACKUP, e)
        }
    }

    private fun failed(reason: BackupReadException.Reason, e: Throwable): Result<BackupContent> {
        Logger.error("Backup not imported: $reason", e)
        return Result.failure(e as? BackupReadException ?: BackupReadException(reason, e))
    }

    /**
     * Restores [content] onto what the app has now, in this order: the settings through [applySettings] (the settings
     * screens' own path), the app rules, the custom domains and the blocklists. Then the running firewall gets each
     * change. The settings are a patch: what a backup does not hold stays as it is, so the firewall mode and its state,
     * the app lock, premium and the first-run flags never change. Domains and lists already there are not added again.
     */
    suspend fun restore(
        content: BackupContent,
        applySettings: suspend (patch: (Settings) -> Settings) -> Pair<Settings, Settings>?
    ): Result<RestoreResult> {
        var rulesChanged = false
        var domainsChanged = false
        var lists = ListsRestore(changed = false, downloads = emptyList())
        var appsNotInstalled = 0
        return try {
            content.settings?.let { backup ->
                val (before, after) = applySettings { current -> backup.applyTo(current) }
                    ?: throw IOException("The settings were not saved")
                // Root mode uses the defaults for apps without their own rules
                rulesChanged = before.wiFiDefault != after.wiFiDefault || before.cellularDefault != after.cellularDefault
                if (before.autoUpdateEnabled != after.autoUpdateEnabled || before.autoUpdateInterval != after.autoUpdateInterval) {
                    AutoUpdateManager.ensureAutoUpdateScheduled(context, after.autoUpdateInterval, after.autoUpdateEnabled)
                }
            }
            withContext(Dispatchers.IO) {
                restoreApplications(content.applications).let { (changed, notInstalled) ->
                    rulesChanged = rulesChanged || changed
                    appsNotInstalled = notInstalled
                }
                domainsChanged = restoreDomains(content.customDomains)
                lists = restoreBlocklists(content.customBlocklists)
            }
            Logger.info("Backup imported successfully")
            Result.success(RestoreResult(content.invalidDomains, appsNotInstalled))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Logger.error("Failed to import backup", e)
            Result.failure(e)
        } finally {
            // Also after a failure: what was written reaches the firewall
            Logger.debug {
                "[Backup] Restored rulesChanged=$rulesChanged domainsChanged=$domainsChanged listsChanged=${lists.changed} " +
                    "downloads=${lists.downloads.size} appsNotInstalled=$appsNotInstalled invalidDomains=${content.invalidDomains}"
            }
            withContext(Dispatchers.Main) {
                if (rulesChanged) firewallManager.updateFirewallRules(null)
                // The update reloads the rules once its lists are downloaded
                if (lists.downloads.isNotEmpty()) RuleDatabaseUpdateWorker.enqueueListUpdate(context, lists.downloads.toTypedArray())
                if (domainsChanged || (lists.changed && lists.downloads.isEmpty())) externalScope.launch { firewallManager.updateDomains() }
            }
        }
    }

    // Returns whether a row changed, and how many apps of the backup have no row: not installed here
    private suspend fun restoreApplications(apps: List<ApplicationBackup>): Pair<Boolean, Int> {
        if (apps.isEmpty()) return false to 0
        val rows = applicationUseCases.getApplications.execute().fold(
            ifSuccess = { rows -> rows.associateBy { it.packageID } },
            ifFailure = { throw IOException(it.message) }
        )
        var changed = false
        var notInstalled = 0
        // The last entry of a package counts
        for (backup in apps.associateBy { it.packageID }.values) {
            val row = rows[backup.packageID]
            if (row == null) {
                notInstalled++
                continue
            }
            val restored = row.copy(
                internetAccess = backup.internetAccess,
                cellularAccess = backup.cellularAccess,
                bypassVpn = backup.bypassVpn,
                isPinned = backup.isPinned
            )
            if (restored == row) continue
            applicationUseCases.updateApplication.execute(restored).fold(ifSuccess = {}, ifFailure = { throw IOException(it.message) })
            changed = true
        }
        Logger.debug { "[Backup] App rules: ${apps.size - notInstalled} installed, $notInstalled not installed, changed=$changed" }
        return changed to notInstalled
    }

    // An entry already there (the same domain in the same list) only gets the backup's on/off state
    private suspend fun restoreDomains(domains: List<CustomDomainBackup>): Boolean {
        if (domains.isEmpty()) return false
        val existing = (customDomainRepository.getAllowlistDomains().first() + customDomainRepository.getBlocklistDomains().first())
            .associateBy { it.domain to it.isAllowlist }
            .toMutableMap()
        var added = 0
        var switched = 0
        for (backup in domains) {
            val key = backup.domain to backup.isAllowlist
            val current = existing[key]
            if (current == null) {
                val domain = CustomDomain(
                    domain = backup.domain,
                    description = backup.description,
                    isRegex = backup.isRegex,
                    isAllowlist = backup.isAllowlist,
                    isEnabled = backup.isEnabled
                )
                existing[key] = domain.copy(id = customDomainRepository.insertDomain(domain))
                added++
            } else if (current.isEnabled != backup.isEnabled) {
                customDomainRepository.updateDomainEnabled(current.id, backup.isEnabled)
                existing[key] = current.copy(isEnabled = backup.isEnabled)
                switched++
            }
        }
        Logger.debug { "[Backup] Custom domains: ${domains.size} in the backup, $added added, $switched switched" }
        return added + switched > 0
    }

    private class ListsRestore(val changed: Boolean, val downloads: List<String>)

    /**
     * Adds the lists of the backup to the lists the app uses (the shared [config]), and gives those already there (same
     * URL) the backup's state. Old built-in lists move to their current ones, as at an update. Returns the lists to
     * download: the added ones and those turned on, as a list that is off is not downloaded.
     */
    private fun restoreBlocklists(lists: List<CustomBlocklistBackup>): ListsRestore {
        if (lists.isEmpty()) return ListsRestore(changed = false, downloads = emptyList())
        val items = config.hosts.items.toMutableList()
        val downloads = LinkedHashSet<String>()
        var changed = false
        for (backup in lists) {
            val state = when (backup.state) {
                "DENY" -> HostState.DENY
                "ALLOW" -> HostState.ALLOW
                else -> HostState.IGNORE
            }
            val index = items.indexOfFirst { it.data == backup.url }
            if (index < 0) {
                items += HostFile(title = backup.title, data = backup.url, state = state)
                if (state != HostState.IGNORE) downloads += backup.url
                changed = true
            } else if (items[index].state != state) {
                if (items[index].state == HostState.IGNORE) downloads += backup.url
                items[index] = items[index].copy(state = state)
                changed = true
            }
        }
        if (!changed) {
            Logger.debug { "[Blocklist] Backup lists: all ${lists.size} already there" }
            return ListsRestore(changed = false, downloads = emptyList())
        }
        val restored = Configuration(hosts = config.hosts.copy(items = items))
        restored.migrateBuiltInLists()?.let { downloads += it }
        val urls = restored.hosts.items.mapTo(HashSet()) { it.data }
        downloads.retainAll { it in urls }
        // A new list, so whoever reads the old one meanwhile is not disturbed
        config.hosts.items = restored.hosts.items
        config.save()
        Logger.debug { "[Blocklist] Backup lists: ${config.hosts.items.size} lists now, downloading ${downloads.toList()}" }
        return ListsRestore(changed = true, downloads = downloads.toList())
    }

    // Only the entries chosen and valid; the settings unless the file has none
    private fun check(
        data: BackupData,
        restoreSettings: Boolean,
        restoreDomains: Boolean,
        restoreBlocklists: Boolean,
        restoreApplications: Boolean
    ): BackupContent {
        // Before settingsIncluded, an export without settings wrote these placeholders
        val hasSettings = data.settingsIncluded ?: (data.settings.copy(
            useNetworkDnsOnCaptivePortal = SETTINGS_NOT_INCLUDED.useNetworkDnsOnCaptivePortal,
            useNetworkDns = SETTINGS_NOT_INCLUDED.useNetworkDns,
            allowIpv6 = SETTINGS_NOT_INCLUDED.allowIpv6
        ) != SETTINGS_NOT_INCLUDED)
        if (restoreSettings && !hasSettings) Logger.debug { "[Backup] The file has no settings, keeping the current ones" }

        val domains = if (restoreDomains) data.customDomains.map { it.checked() } else emptyList()
        val validDomains = domains.filterNotNull()

        val blocklists = if (restoreBlocklists) {
            data.customBlocklists.mapNotNull { list ->
                val url = list.url.trim()
                if (url.length > MAX_URL_LENGTH || LIST_SCHEMES.none { url.startsWith(it, ignoreCase = true) }) {
                    Logger.debug { "[Backup] Skipping the list ${list.title}: not an http(s) or content URL" }
                    null
                } else {
                    list.copy(title = list.title.ifBlank { url }, url = url)
                }
            }
        } else emptyList()

        val applications = if (restoreApplications) data.applications.filter { it.packageID.isNotBlank() } else emptyList()

        return BackupContent(
            settings = data.settings.takeIf { restoreSettings && hasSettings },
            customDomains = validDomains,
            customBlocklists = blocklists,
            applications = applications,
            invalidDomains = domains.size - validDomains.size
        )
    }

    // The entry as Domain Management saves it, or null when Domain Management would refuse it. A regex must also not
    // take long on a name that almost matches: it runs on the tunnel thread for every DNS query.
    private fun CustomDomainBackup.checked(): CustomDomainBackup? {
        val value = if (isRegex) domain.trim() else domain.trim().lowercase()
        val valid = if (isRegex) BackupRegexCheck.isSafe(value) else isValidDomain(value)
        if (!valid) {
            Logger.debug { "[Backup] Skipping the custom domain $value regex=$isRegex: invalid" }
            return null
        }
        return copy(domain = value)
    }

    private fun isValidDomain(domain: String): Boolean =
        domain.isNotEmpty() && domain.contains('.') && domain.length <= 253 &&
            domain.split('.').all { label ->
                label.isNotEmpty() && label.length <= 63 && !label.startsWith('-') && !label.endsWith('-') &&
                    label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }
            }

    private fun fileSize(uri: Uri): Long? = try {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            val column = cursor.getColumnIndex(OpenableColumns.SIZE)
            if (column >= 0 && cursor.moveToFirst() && !cursor.isNull(column)) cursor.getLong(column).takeIf { it >= 0 } else null
        }
    } catch (e: Exception) {
        Logger.debug(e) { "[Backup] File size unknown" }
        null
    }

    // Streams the JSON, and stops at MAX_BACKUP_BYTES when the size was not known before
    @OptIn(ExperimentalSerializationApi::class)
    private fun decode(input: InputStream): BackupData =
        json.decodeFromStream(LimitedInputStream(input.buffered(), MAX_BACKUP_BYTES))

    private class TooLargeException : IOException("Larger than $MAX_BACKUP_BYTES bytes")

    private class LimitedInputStream(input: InputStream, private val limit: Long) : FilterInputStream(input) {
        private var count = 0L

        override fun read(): Int = super.read().also { if (it >= 0) add(1) }

        override fun read(b: ByteArray, off: Int, len: Int): Int = super.read(b, off, len).also { if (it > 0) add(it.toLong()) }

        override fun skip(n: Long): Long = super.skip(n).also { add(it) }

        private fun add(n: Long) {
            count += n
            if (count > limit) throw TooLargeException()
        }
    }

    private fun Throwable.causes(): Sequence<Throwable> = generateSequence(this) { it.cause.takeIf { cause -> cause !== it } }

    companion object {
        const val MAX_BACKUP_BYTES = 20L * 1024 * 1024
        private const val MAX_URL_LENGTH = 2048
        private val LIST_SCHEMES = listOf("https://", "http://", "content://")

        // What an export without settings writes in their place: older versions require the field
        private val SETTINGS_NOT_INCLUDED = SettingsBackup(
            automaticTheme = true,
            darkTheme = false,
            useDynamicIcons = false,
            dynamicTheme = false,
            amoledTheme = false,
            customColor = -7896468,
            screenProtection = false,
            blockPort80 = false,
            logs = false,
            showSystemPackages = false,
            showOfflinePackages = false,
            wiFiDefault = true,
            cellularDefault = true,
            startOnBoot = true,
            allowLocal = true,
            blockWifiWhenScreenOff = false,
            blockCellularWhenScreenOff = false,
            permanentNotification = false,
            networkSpeedMonitor = false,
            sendNotificationOnInstall = false,
            malwareProtection = false,
            adBlocker = false,
            trackerProtection = false,
            autoUpdateInterval = 24 * 60 * 60 * 1000L,
            useNetworkDnsOnCaptivePortal = true,
            useNetworkDns = true,
            allowIpv6 = false
        )
    }
}

/**
 * The backed-up preferences put onto [current]. Everything else stays: the firewall mode and the state the firewalls
 * write, the app lock, premium, the first-run flags. A field an older backup does not have keeps its current value, and
 * so do DNS servers that are not valid addresses.
 */
internal fun SettingsBackup.applyTo(current: Settings): Settings {
    // As the custom DNS dialog accepts them: the first IPv4 server, the others may be empty
    val dnsValid = dnsServer1 != null && isIpv4(dnsServer1) &&
        (dnsServer2.isNullOrEmpty() || isIpv4(dnsServer2)) &&
        (dnsServer1v6.isNullOrEmpty() || isIpv6(dnsServer1v6)) &&
        (dnsServer2v6.isNullOrEmpty() || isIpv6(dnsServer2v6))
    if (dnsServer1 != null && !dnsValid) Logger.debug { "[Backup] DNS servers in the backup are not valid addresses, keeping the current ones" }
    return current.copy(
        automaticTheme = automaticTheme,
        darkTheme = darkTheme,
        useDynamicIcons = useDynamicIcons,
        dynamicTheme = dynamicTheme,
        amoledTheme = amoledTheme,
        customColor = customColor,
        screenProtection = screenProtection,
        blockPort80 = blockPort80,
        logs = logs,
        showSystemPackages = showSystemPackages,
        showOfflinePackages = showOfflinePackages,
        wiFiDefault = wiFiDefault,
        cellularDefault = cellularDefault,
        startOnBoot = startOnBoot,
        allowLocal = allowLocal,
        blockWifiWhenScreenOff = blockWifiWhenScreenOff,
        blockCellularWhenScreenOff = blockCellularWhenScreenOff,
        permanentNotification = permanentNotification,
        networkSpeedMonitor = networkSpeedMonitor,
        sendNotificationOnInstall = sendNotificationOnInstall,
        autoUpdateInterval = autoUpdateInterval.takeIf { it > 0 } ?: current.autoUpdateInterval,
        autoUpdateEnabled = autoUpdateEnabled ?: current.autoUpdateEnabled,
        useNetworkDnsOnCaptivePortal = useNetworkDnsOnCaptivePortal,
        useNetworkDns = useNetworkDns,
        allowIpv6 = allowIpv6,
        dnsServer1 = if (dnsValid) dnsServer1!! else current.dnsServer1,
        dnsServer2 = if (dnsValid) dnsServer2.orEmpty() else current.dnsServer2,
        dnsServer1v6 = if (dnsValid) dnsServer1v6.orEmpty() else current.dnsServer1v6,
        dnsServer2v6 = if (dnsValid) dnsServer2v6.orEmpty() else current.dnsServer2v6
    )
}

private val IPV4 = Regex("^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")

private fun isIpv4(address: String): Boolean = IPV4.matches(address)

// A numeric IPv6 address, also with "::" and an IPv4 tail. Never resolves a name.
private fun isIpv6(address: String): Boolean {
    if (address.length > 45 || address.count { it == ':' } < 2) return false
    val halves = address.split("::")
    if (halves.size > 2) return false
    var groups = 0
    for ((i, half) in halves.withIndex()) {
        if (half.isEmpty()) continue
        val parts = half.split(':')
        for ((j, part) in parts.withIndex()) {
            val last = i == halves.lastIndex && j == parts.lastIndex
            groups += when {
                last && part.contains('.') -> if (isIpv4(part)) 2 else return false
                part.length in 1..4 && part.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' } -> 1
                else -> return false
            }
        }
    }
    return if (halves.size == 2) groups <= 7 else groups == 8
}

/**
 * Custom domain regexes from a backup file. Domain Management only checks that a pattern compiles. A file can also
 * hold a pattern such as (a+)+ or (a|aa)*, whose matching takes exponential time on a name that almost matches, which
 * would stall every DNS answer. Android matches regexes in native code, which cannot be stopped, so each pattern is
 * matched against such names of growing length, and refused once one match takes too long: the slowest probe then
 * costs at most the growth of one step over the limit.
 */
internal object BackupRegexCheck {
    private const val MAX_LENGTH = 1024
    private const val SLOW_NS = 5_000_000L
    private val LENGTHS = 8..48 step 4

    fun isSafe(pattern: String): Boolean {
        if (pattern.isEmpty() || pattern.length > MAX_LENGTH) return false
        val regex = try {
            Regex(pattern, RegexOption.IGNORE_CASE)
        } catch (e: Exception) {
            return false
        }
        return try {
            for (unit in units(pattern)) {
                for (length in LENGTHS) {
                    val name = unit.repeat(length / unit.length + 1).take(length) + "!"
                    // Twice before refusing it, so a pause of the app (garbage collection) does not count
                    if (time { regex.matches(name) } > SLOW_NS && time { regex.matches(name) } > SLOW_NS) {
                        Logger.debug { "[Backup] Regex $pattern is slow on \"$name\"" }
                        return false
                    }
                }
            }
            true
        } catch (e: Exception) {
            false
        } catch (e: StackOverflowError) {
            false
        }
    }

    private inline fun time(block: () -> Unit): Long {
        val start = System.nanoTime()
        block()
        return System.nanoTime() - start
    }

    // What names repeat: the characters DNS names and the pattern use, alone and with dots, and the pattern's literals
    private fun units(pattern: String): List<String> {
        val chars = ("a0-._" + pattern.lowercase().filter { it in 'a'..'z' || it in '0'..'9' }).toSet().take(16)
        val literals = pattern.lowercase().filter { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }.take(16)
        return chars.flatMap { listOf("$it", "$it.") } + listOfNotNull(literals.ifEmpty { null })
    }
}
