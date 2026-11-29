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
import com.kin.athena.domain.model.AccessType
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.repository.ApplicationRepository
import javax.inject.Inject

class UpdateApplicationAccess @Inject constructor(
    private val packageRepository: ApplicationRepository
) {
    /**
     * Saves a rule change the user made on [after], a copy of [before] (the row as the screen showed it). Only the
     * Wi-Fi, mobile and VPN bypass columns that differ are written, all three when [before] is unknown. The uid and the
     * pin are never written, so a stale copy cannot put back values another writer saved since.
     */
    suspend fun execute(before: Application?, after: Application): Result<Unit, Error> {
        return try {
            val packageId = after.packageID
            if (before == null || before.internetAccess != after.internetAccess) {
                packageRepository.updateNetworkAccess(packageId, AccessType.WIFI, after.internetAccess)
            }
            if (before == null || before.cellularAccess != after.cellularAccess) {
                packageRepository.updateNetworkAccess(packageId, AccessType.CELLULAR, after.cellularAccess)
            }
            if (before == null || before.bypassVpn != after.bypassVpn) {
                packageRepository.updateBypassVpn(packageId, after.bypassVpn)
            }
            Result.Success(Unit)
        } catch (e: Exception) {
            Result.Failure(Error.ServerError(e.message ?: "Error while updating the access of package ${after.packageID}"))
        }
    }
}
