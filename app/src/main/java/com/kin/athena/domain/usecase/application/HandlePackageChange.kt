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
import com.kin.athena.domain.model.PackageChange
import com.kin.athena.domain.repository.ApplicationRepository
import javax.inject.Inject

/**
 * Applies a package broadcast to the app's row. The firewall services and the app list all receive the same
 * broadcast, in any order, so this is idempotent: each change writes only the columns it is about, never the access,
 * pin or VPN bypass the user set.
 */
class HandlePackageChange @Inject constructor(
    private val packageRepository: ApplicationRepository
) {
    /** Returns the app's row after the change, or null when there is none (removed, or never added). */
    suspend fun execute(change: PackageChange): Result<Application?, Error> {
        return try {
            when (change) {
                is PackageChange.Installed -> {
                    val app = change.application
                    val existing = packageRepository.getApplicationByID(app.packageID)
                    when {
                        // Ignored if another receiver added the row a moment ago
                        existing == null -> packageRepository.insertApplication(app)
                        // The app was uninstalled while Athena was not listening, or the row was restored from
                        // another device: it keeps the user's rules and follows the new uid
                        existing.uid != app.uid -> packageRepository.moveUid(app.packageID, existing.uid, app.uid)
                    }
                }
                is PackageChange.Updated -> change.application.let {
                    packageRepository.updatePackageInfo(it.packageID, it.displayName, it.requiresNetwork)
                }
                // pm uninstall -k keeps the app's uid and data, and so its rules
                is PackageChange.Removed -> if (change.dataRemoved) packageRepository.deleteApplicationByID(change.packageId)
            }
            Result.Success(packageRepository.getApplicationByID(change.packageId))
        } catch (e: Exception) {
            Result.Failure(Error.ServerError(e.message ?: "Error while handling a change of package ${change.packageId}"))
        }
    }
}
