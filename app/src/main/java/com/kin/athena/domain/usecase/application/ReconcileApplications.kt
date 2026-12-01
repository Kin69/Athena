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

package com.kin.athena.domain.usecase.application

import com.kin.athena.core.utils.Error
import com.kin.athena.core.utils.Result
import com.kin.athena.domain.repository.ApplicationRepository
import javax.inject.Inject

data class UidChange(val packageID: String, val oldUid: Int, val newUid: Int)

data class ReconcileResult(val uidChanged: List<UidChange>, val removed: List<String>)

/**
 * Brings the rows in line with Android after changes no receiver saw: Athena stopped, its process dead, or a restore
 * of its data. A row whose app got another uid (reinstalled meanwhile) follows the new uid and keeps its rules; the
 * row of an app that is gone is deleted, as a live uninstall does.
 */
class ReconcileApplications @Inject constructor(
    private val packageRepository: ApplicationRepository
) {
    /**
     * [known]: package -> uid of every package Android still keeps for this user, including apps uninstalled with
     * `pm uninstall -k` and archived apps, which keep their uid and their rules. [askAgain] answers the same again: when
     * more than [MASS_REMOVAL] rows would be deleted, only rows missing from both answers are, since Android can
     * briefly answer with a partial list. Null: delete none.
     */
    suspend fun execute(known: Map<String, Int>, askAgain: suspend () -> Map<String, Int>? = { null }): Result<ReconcileResult, Error> {
        return try {
            if (known.isEmpty()) {
                return Result.Failure(Error.ServerError("No installed packages, applications not reconciled"))
            }
            val rows = packageRepository.getAllApplications()
            // Both writes only apply if the row still has the uid read here: a receiver may have changed it meanwhile
            val moved = rows.mapNotNull { row ->
                known[row.packageID]?.takeIf { it != row.uid }?.let { UidChange(row.packageID, row.uid, it) }
            }.filter { packageRepository.moveUid(it.packageID, it.oldUid, it.newUid) > 0 }
            val gone = rows.filter { it.packageID !in known }.let { gone ->
                if (gone.size <= MASS_REMOVAL) gone else askAgain()?.let { again -> gone.filter { it.packageID !in again } }.orEmpty()
            }
            val removed = gone
                .filter { packageRepository.deleteApplicationWithUid(it.packageID, it.uid) > 0 }
                .map { it.packageID }
            Result.Success(ReconcileResult(moved, removed))
        } catch (e: Exception) {
            Result.Failure(Error.ServerError(e.message ?: "Error while reconciling applications"))
        }
    }

    private companion object {
        const val MASS_REMOVAL = 30
    }
}