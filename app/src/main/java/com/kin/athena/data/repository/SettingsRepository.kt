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

package com.kin.athena.data.repository

import android.net.NetworkCapabilities
import android.net.ConnectivityManager
import android.app.ActivityManager
import android.content.Context
import android.net.VpnService
import android.os.Build
import androidx.datastore.core.DataMigration
import androidx.datastore.core.DataStore
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.*
import androidx.datastore.preferences.preferencesDataStore
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.constants.AppConstants
import kotlinx.coroutines.flow.first
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.repository.SettingsRepository
import java.lang.reflect.Modifier
import kotlin.math.abs

// A settings file that cannot be read starts over with the defaults instead of failing every start of the app
private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(
    AppConstants.DatabaseConstants.SETTINGS_DATABASE_NAME,
    corruptionHandler = ReplaceFileCorruptionHandler { e ->
        Logger.error("Settings file unreadable, starting over with the defaults", e)
        emptyPreferences()
    },
    produceMigrations = { context -> listOf(KeepFixedDnsMigration, RemovedSettingsMigration, FirewallRunningMigration(context)) }
)

/**
 * The DNS server "Automatic (network DNS)" (Settings.useNetworkDns) is the default for new installs only. Settings saved
 * before it existed have no useNetworkDns key, which would read as the new default: they get false, so those installs
 * keep the fixed server they used (their dnsServer1, or its unchanged default when it was never saved). A new install
 * has no settings at all and keeps the default.
 */
private object KeepFixedDnsMigration : DataMigration<Preferences> {
    private val key = booleanPreferencesKey("useNetworkDns")

    override suspend fun shouldMigrate(currentData: Preferences): Boolean {
        return currentData.asMap().isNotEmpty() && !currentData.contains(key)
    }

    override suspend fun migrate(currentData: Preferences): Preferences {
        Logger.debug { "[Settings] Settings from before automatic DNS: keeping the fixed DNS server ${currentData[stringPreferencesKey("dnsServer1")] ?: "(default)"}" }
        return currentData.toMutablePreferences().apply { this[key] = false }
    }

    override suspend fun cleanUp() {}
}

/**
 * 1.80 did not save whether the firewall ran (Settings.firewallRunning), which would read as off: an update would
 * leave the firewall off, and root mode would even remove the rules 1.80 left in the kernel. Settings without the key
 * get it once. A new install has no settings and keeps the default; a version that saved the key is never migrated.
 * - Root and Shizuku mode: their blocks outlive the process, so firewallRunningUnknown has the firewall's first
 *   reconcile read it from the kernel (RootFirewall, ShizukuFirewallController).
 * - VPN mode: on if the old process was a foreground service (its VPN) when the update replaced it and Athena still
 *   has the VPN consent. Android 10 and older keep no record of that: off, as 1.80 itself left it after an update.
 */
private class FirewallRunningMigration(private val context: Context) : DataMigration<Preferences> {
    private val running = booleanPreferencesKey("firewallRunning")
    private val unknown = booleanPreferencesKey("firewallRunningUnknown")

    override suspend fun shouldMigrate(currentData: Preferences): Boolean {
        return currentData.asMap().isNotEmpty() && !currentData.contains(running)
    }

    override suspend fun migrate(currentData: Preferences): Preferences {
        // The mode as BootReceiver picks it
        val kernel = currentData[booleanPreferencesKey("useRootMode")] == true || currentData[booleanPreferencesKey("useShizukuMode")] == true
        if (kernel) Logger.warn("[Settings] Settings from before firewallRunning: root or Shizuku mode, read from the kernel")
        val vpn = !kernel && vpnRanAtUpdate(currentData)
        return currentData.toMutablePreferences().apply {
            this[running] = vpn
            if (kernel) this[unknown] = true
        }
    }

    // The last death of Athena's main process happened at the update, as a foreground service, and the VPN consent is kept
    private fun vpnRanAtUpdate(data: Preferences): Boolean {
        // The speed monitor is a foreground service of its own
        val speedMonitor = data[booleanPreferencesKey("networkSpeedMonitor")] == true
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R || speedMonitor) {
            Logger.warn("[Settings] Settings from before firewallRunning: vpn=false sdk=${Build.VERSION.SDK_INT} speedMonitor=$speedMonitor")
            return false
        }
        return try {
            val updatedAt = context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime
            val exit = context.getSystemService(ActivityManager::class.java)
                ?.getHistoricalProcessExitReasons(null, 0, 0)
                ?.firstOrNull { it.processName == context.packageName }
            val atUpdate = exit != null && abs(exit.timestamp - updatedAt) <= UPDATE_WINDOW_MS
            val foregroundService = exit?.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
            // prepare() with a kept consent takes the VPN slot and disconnects the user's other VPN: asked only when
            // Athena did run at the update, and never while another VPN is up
            val otherVpn = isVpnUp()
            val consent = atUpdate && foregroundService && !otherVpn && VpnService.prepare(context) == null
            val ran = consent
            Logger.warn(
                "[Settings] Settings from before firewallRunning: vpn=$ran otherVpn=$otherVpn exitReason=${exit?.reason} " +
                    "importance=${exit?.importance} msFromUpdate=${exit?.let { it.timestamp - updatedAt }}"
            )
            ran
        } catch (e: Exception) {
            Logger.error("Failed to read how the old version ended: ${e.message}", e)
            false
        }
    }

    /** Whether any VPN is connected. Athena's own ended with the old process. Unknown counts as yes, see above. */
    @Suppress("DEPRECATION")
    private fun isVpnUp(): Boolean {
        val connectivity = context.getSystemService(ConnectivityManager::class.java) ?: return true
        return connectivity.allNetworks.any {
            connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }

    override suspend fun cleanUp() {}

    private companion object {
        // The update stops the old process right before it records its time
        const val UPDATE_WINDOW_MS = 60_000L
    }
}

/**
 * Settings that were removed (they were never read): their stored keys are deleted. A name here must never be used for
 * a new setting.
 */
private object RemovedSettingsMigration : DataMigration<Preferences> {
    private val names = setOf("malwareProtection", "adBlocker", "trackerProtection", "dontShowHelp", "ipv6")

    override suspend fun shouldMigrate(currentData: Preferences): Boolean {
        return currentData.asMap().keys.any { it.name in names }
    }

    override suspend fun migrate(currentData: Preferences): Preferences {
        val stale = currentData.asMap().keys.filter { it.name in names }
        Logger.debug { "[Settings] Deleting the keys of removed settings ${stale.map { it.name }}" }
        return currentData.toMutablePreferences().apply { stale.forEach { remove(it) } }
    }

    override suspend fun cleanUp() {}
}

// Skips the compiler's static final fields, such as Compose's $stable. Writing one
// by reflection throws IllegalAccessException when targeting Android 17.
private val settingsFields = Settings::class.java.declaredFields.filterNot { Modifier.isStatic(it.modifiers) }

class SettingsRepositoryImpl(private val context: Context) : SettingsRepository {

    override suspend fun loadSettings(): Settings {
        return context.dataStore.data.first().toSettings()
    }

    // Reads, changes and writes in one edit, so a concurrent writer cannot undo the change
    override suspend fun updateSettings(transform: (Settings) -> Settings) {
        context.dataStore.edit { preferences -> preferences.write(transform(preferences.toSettings())) }
    }

    private fun MutablePreferences.write(settings: Settings) {
        val preferences = this
        settingsFields.forEach { field ->
            field.isAccessible = true
            val key = field.name
            when (val value = field.get(settings)) {
                // A key is found by its name whatever its type
                null -> preferences.remove(booleanPreferencesKey(key))
                is Boolean -> preferences[booleanPreferencesKey(key)] = value
                is String -> preferences[stringPreferencesKey(key)] = value
                is Int -> preferences[intPreferencesKey(key)] = value
                is Float -> preferences[floatPreferencesKey(key)] = value
                is Long -> preferences[longPreferencesKey(key)] = value
                else -> throw IllegalArgumentException("Unsupported type: ${value.javaClass}")
            }
        }
    }

    private fun Preferences.toSettings(): Settings {
        val preferences = this
        val settings = Settings()

        settingsFields.forEach { field ->
            field.isAccessible = true
            val key = field.name
            val value = when {
                Boolean::class.java == field.type || java.lang.Boolean::class.java == field.type -> preferences[booleanPreferencesKey(key)] ?: field.get(settings) as? Boolean
                String::class.java == field.type || java.lang.String::class.java == field.type  -> preferences[stringPreferencesKey(key)] ?: field.get(settings) as? String
                Int::class.java == field.type  || Integer::class.java == field.type  -> preferences[intPreferencesKey(key)] ?: field.get(settings) as? Int
                Float::class.java == field.type  || java.lang.Float::class.java == field.type -> preferences[floatPreferencesKey(key)] ?: field.get(settings) as? Float
                Long::class.java == field.type  || java.lang.Long::class.java == field.type -> preferences[longPreferencesKey(key)] ?: field.get(settings) as? Long
                else -> null
            }
            field.set(settings, value)
        }

        return settings
    }
}
