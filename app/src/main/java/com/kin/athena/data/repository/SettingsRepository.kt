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

import android.content.Context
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
import kotlinx.coroutines.flow.map
import java.lang.reflect.Modifier

// A settings file that cannot be read starts over with the defaults instead of failing every start of the app
private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(
    AppConstants.DatabaseConstants.SETTINGS_DATABASE_NAME,
    corruptionHandler = ReplaceFileCorruptionHandler { e ->
        Logger.error("Settings file unreadable, starting over with the defaults", e)
        emptyPreferences()
    },
    produceMigrations = { listOf(KeepFixedDnsMigration) }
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

// Skips the compiler's static final fields, such as Compose's $stable. Writing one
// by reflection throws IllegalAccessException when targeting Android 17.
private val settingsFields = Settings::class.java.declaredFields.filterNot { Modifier.isStatic(it.modifiers) }

class SettingsRepositoryImpl(private val context: Context) : SettingsRepository {

    override suspend fun saveSettings(settings: Settings) {
        context.dataStore.edit { preferences -> preferences.write(settings) }
    }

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
                is Boolean? -> value?.let { preferences[booleanPreferencesKey(key)] = it } ?: preferences.remove(booleanPreferencesKey(key))
                is String? -> value?.let { preferences[stringPreferencesKey(key)] = it } ?: preferences.remove(stringPreferencesKey(key))
                is Int? -> value?.let { preferences[intPreferencesKey(key)] = it } ?: preferences.remove(intPreferencesKey(key))
                is Float? -> value?.let { preferences[floatPreferencesKey(key)] = it } ?: preferences.remove(floatPreferencesKey(key))
                is Long? -> value?.let { preferences[longPreferencesKey(key)] = it } ?: preferences.remove(longPreferencesKey(key))
                null -> preferences.remove(stringPreferencesKey(key))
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
