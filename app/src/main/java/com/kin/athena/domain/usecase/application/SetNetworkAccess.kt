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

class SetNetworkAccess @Inject constructor(
    private val packageRepository: ApplicationRepository
) {
    /** Sets [packageId]'s access on [accessType] to [allowed], also for apps sharing its uid, and returns the saved row. */
    suspend fun execute(packageId: String, accessType: AccessType, allowed: Boolean): Result<Application, Error> {
        return try {
            if (packageRepository.updateNetworkAccess(packageId, accessType, allowed) == 0) {
                return Result.Failure(Error.ServerError("Application $packageId was not found"))
            }
            packageRepository.getApplicationByID(packageId)?.let { Result.Success(it) }
                ?: Result.Failure(Error.ServerError("Application $packageId was not found"))
        } catch (e: Exception) {
            Result.Failure(Error.ServerError(e.message ?: "Error while setting $accessType access for package $packageId"))
        }
    }
}
