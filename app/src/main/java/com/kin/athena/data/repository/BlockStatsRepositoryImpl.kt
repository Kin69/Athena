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
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.kin.athena.core.utils.constants.AppConstants
import com.kin.athena.domain.model.BlockStats
import com.kin.athena.domain.repository.BlockStatsRepository
import kotlinx.coroutines.flow.first

// Its own file: written every few minutes while the firewall blocks, which the settings should not be
private val Context.blockStatsStore: DataStore<Preferences> by preferencesDataStore(AppConstants.DatabaseConstants.BLOCK_STATS_NAME)

private val DAY = longPreferencesKey("day")
private val BLOCKED = longPreferencesKey("blocked")

class BlockStatsRepositoryImpl(private val context: Context) : BlockStatsRepository {

    override suspend fun load(): BlockStats {
        val preferences = context.blockStatsStore.data.first()
        return BlockStats(day = preferences[DAY] ?: 0, blocked = preferences[BLOCKED] ?: 0)
    }

    override suspend fun save(stats: BlockStats) {
        context.blockStatsStore.edit {
            it[DAY] = stats.day
            it[BLOCKED] = stats.blocked
        }
    }
}
