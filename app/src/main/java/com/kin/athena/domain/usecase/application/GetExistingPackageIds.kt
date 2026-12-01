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

import com.kin.athena.domain.repository.ApplicationRepository
import javax.inject.Inject
import com.kin.athena.core.utils.Result
import com.kin.athena.core.utils.Error

class GetExistingPackageIds @Inject constructor(
    private val applicationRepository: ApplicationRepository
) {
    suspend fun execute(packageIds: List<String>): List<String> {
        // Not an IN list: SQLite before 3.32 (Android 11 and older) takes at most 999 parameters
        val stored = applicationRepository.getAllPackageIds().toHashSet()
        return packageIds.filter { it in stored }
    }
}