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

package com.kin.athena.data.local.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.kin.athena.domain.model.Log
import com.kin.athena.domain.model.LogDestinationCount
import com.kin.athena.domain.model.LogIdRange
import kotlinx.coroutines.flow.Flow

@Dao
interface LogDao {

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertLogs(logs: List<Log>)

    @Query("DELETE FROM logs WHERE id = :id")
    suspend fun deleteLogById(id: Int)

    @Query("DELETE FROM logs")
    suspend fun deleteLogs()

    @Query("DELETE FROM logs WHERE id < :id")
    suspend fun deleteLogsBefore(id: Int): Int

    @Query("SELECT * FROM logs WHERE id = :id")
    suspend fun getLogById(id: Int): Log?

    @Query("SELECT * FROM logs")
    fun getAllLogs(): Flow<List<Log>>

    @Query("SELECT * FROM logs WHERE id > :afterId ORDER BY id LIMIT :limit")
    suspend fun getLogsAfter(afterId: Int, limit: Int): List<Log>

    @Query("SELECT MIN(id) AS first_id, MAX(id) AS last_id FROM logs")
    suspend fun getLogIdRange(): LogIdRange

    @Query("SELECT MIN(id) AS first_id, MAX(id) AS last_id FROM logs")
    fun observeLogIdRange(): Flow<LogIdRange>

    // The app's most frequent destinations (name, else ip), ties by first seen; first_id is the oldest entry with that
    // name or ip, counted only for the rows returned
    @Query(
        """
        SELECT t.destination AS destination, t.hits AS hits,
            (SELECT MIN(m.id) FROM logs m WHERE m.uid = :uid
                AND (m.source_address = t.destination OR m.destination_ip = t.destination)) AS first_id
        FROM (SELECT COALESCE(source_address, destination_ip) AS destination, COUNT(*) AS hits, MIN(id) AS min_id
            FROM logs WHERE uid = :uid GROUP BY destination ORDER BY hits DESC, min_id LIMIT :limit) t
        ORDER BY t.hits DESC, t.min_id
        """
    )
    fun observeTopDestinations(uid: Int, limit: Int): Flow<List<LogDestinationCount>>

    // Ids follow the insert order, so the scan stops at the first entry that is young enough
    @Query("SELECT id FROM logs WHERE packet_time >= :since ORDER BY id LIMIT 1")
    suspend fun getFirstLogIdSince(since: Long): Int?
}
