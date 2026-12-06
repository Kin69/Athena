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

package com.kin.athena.domain.usecase.networkFilter

import com.kin.athena.core.utils.Error
import com.kin.athena.core.utils.Result
import com.kin.athena.core.utils.extensions.normalizeIp
import com.kin.athena.domain.model.Ip
import com.kin.athena.domain.repository.NetworkFilterRepository
import javax.inject.Inject

class AddIp @Inject constructor(
    private val networkFilterRepository: NetworkFilterRepository
) {
    suspend fun execute(ip: Ip): Result<Unit, Error> {
        return try {
            networkFilterRepository.insertIp(Ip(ip.ip.normalizeIp() ?: ip.ip))
            Result.Success(Unit)
        } catch (e: Exception) {
            Result.Failure(Error.ServerError(e.message ?: "Error while adding ip $ip"))
        }
    }
}
