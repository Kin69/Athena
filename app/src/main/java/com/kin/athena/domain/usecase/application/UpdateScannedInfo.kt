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
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.repository.ApplicationRepository
import javax.inject.Inject

/**
 * Saves the label, INTERNET permission and Google Play services flag the package scan found for [applications], all in
 * one transaction. The access, pin and VPN bypass the user set are left as they are.
 */
class UpdateScannedInfo @Inject constructor(
    private val packageRepository: ApplicationRepository
) {
    suspend fun execute(applications: List<Application>): Result<Unit, Error> {
        return try {
            if (applications.isNotEmpty()) packageRepository.updateScannedInfo(applications)
            Result.Success(Unit)
        } catch (e: Exception) {
            Result.Failure(Error.ServerError(e.message ?: "Error while saving ${applications.size} scanned packages"))
        }
    }
}
