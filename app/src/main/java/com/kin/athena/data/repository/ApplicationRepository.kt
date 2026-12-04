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

import com.kin.athena.data.local.provider.DatabaseProvider
import com.kin.athena.domain.model.AccessRow
import com.kin.athena.domain.model.AccessType
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.repository.ApplicationRepository
import kotlinx.coroutines.flow.Flow
import javax.inject.Inject

class ApplicationRepositoryImpl @Inject constructor(
    private val provider: DatabaseProvider
) : ApplicationRepository {

    override suspend fun getAllApplications(): List<Application> {
        return provider.applicationDao().getAllApplications()
    }

    override suspend fun insertApplication(application: Application) {
        provider.applicationDao().insert(application)
    }

    override suspend fun insertApplications(applications: List<Application>) {
        provider.applicationDao().insertAll(applications)
    }

    override suspend fun updateApplication(application: Application) {
        provider.applicationDao().update(application)
    }

    override suspend fun deleteApplication(application: Application) {
        provider.applicationDao().delete(application)
    }

    override suspend fun getApplicationByID(packageId: String): Application? {
        return provider.applicationDao().getApplicationByID(packageId)
    }

    override fun observeApplicationByID(packageId: String): Flow<Application?> {
        return provider.applicationDao().observeApplicationByID(packageId)
    }

    override suspend fun isPackageIdExists(packageId: String): Boolean {
        return provider.applicationDao().isPackageIdExists(packageId)
    }

    override suspend fun getAllPackageIds(): List<String> {
        return provider.applicationDao().getAllPackageIds()
    }

    override suspend fun getAccessRows(): List<AccessRow> {
        return provider.applicationDao().getAccessRows()
    }

    override fun observeAccessRows(): Flow<List<AccessRow>> {
        return provider.applicationDao().observeAccessRows()
    }

    override suspend fun updateScannedInfo(applications: List<Application>) {
        provider.applicationDao().updateScannedInfo(applications)
    }

    override suspend fun getFilteredApplications(
        showSystemPackages: Boolean,
        showOfflinePackages: Boolean,
        searchQuery: String,
        limit: Int,
        offset: Int
    ): List<Application> {
        val results = provider.applicationDao().getFilteredApplications(
            showSystemPackages, showOfflinePackages, searchQuery, limit, offset
        )
        return results
    }

    override suspend fun getFilteredApplicationsCount(
        showSystemPackages: Boolean,
        showOfflinePackages: Boolean,
        searchQuery: String
    ): Int {
        return provider.applicationDao().getFilteredApplicationsCount(
            showSystemPackages, showOfflinePackages, searchQuery
        )
    }

    override suspend fun updatePinnedStatus(packageId: String, isPinned: Boolean) {
        provider.applicationDao().updatePinnedStatus(packageId, isPinned)
    }

    override suspend fun updateNetworkAccess(packageId: String, accessType: AccessType, allowed: Boolean): Int {
        return when (accessType) {
            AccessType.WIFI -> provider.applicationDao().updateWifiAccess(packageId, allowed)
            AccessType.CELLULAR -> provider.applicationDao().updateCellularAccess(packageId, allowed)
        }
    }

    override suspend fun updateBypassVpn(packageId: String, bypassVpn: Boolean): Int {
        return provider.applicationDao().updateBypassVpn(packageId, bypassVpn)
    }

    override suspend fun updatePackageInfo(packageId: String, displayName: String, requiresNetwork: Boolean) {
        provider.applicationDao().updatePackageInfo(packageId, displayName, requiresNetwork)
    }

    override suspend fun deleteApplicationByID(packageId: String) {
        provider.applicationDao().deleteByID(packageId)
    }

    override suspend fun moveUid(packageId: String, oldUid: Int, newUid: Int): Int {
        return provider.applicationDao().moveUid(packageId, oldUid, newUid)
    }

    override suspend fun deleteApplicationWithUid(packageId: String, uid: Int): Int {
        return provider.applicationDao().deleteWithUid(packageId, uid)
    }
}