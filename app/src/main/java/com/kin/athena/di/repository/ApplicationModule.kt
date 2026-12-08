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

package com.kin.athena.di.repository

import android.app.Application
import android.content.Context
import com.kin.athena.data.cache.AppIconCache
import com.kin.athena.data.service.PackageScanner
import com.kin.athena.di.firewall.RulesModule.ApplicationScope
import com.kin.athena.data.local.provider.DatabaseProvider
import com.kin.athena.data.repository.ApplicationRepositoryImpl
import com.kin.athena.domain.repository.ApplicationRepository
import com.kin.athena.domain.usecase.application.AddApplication
import com.kin.athena.domain.usecase.application.AddApplications
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.application.CheckApplicationExists
import com.kin.athena.domain.usecase.application.DeleteApplication
import com.kin.athena.domain.usecase.application.GetApplication
import com.kin.athena.domain.usecase.application.GetApplications
import com.kin.athena.domain.usecase.application.GetExistingPackageIds
import com.kin.athena.domain.usecase.application.GetFilteredApplications
import com.kin.athena.domain.usecase.application.HandlePackageChange
import com.kin.athena.domain.usecase.application.ObserveApplication
import com.kin.athena.domain.usecase.application.ReconcileApplications
import com.kin.athena.domain.usecase.application.SetNetworkAccess
import com.kin.athena.domain.usecase.application.GetAccessRows
import com.kin.athena.domain.usecase.application.ObserveAccessRows
import com.kin.athena.domain.usecase.application.UpdateApplication
import com.kin.athena.domain.usecase.application.UpdateApplicationAccess
import com.kin.athena.domain.usecase.application.UpdatePinnedStatus
import com.kin.athena.domain.usecase.application.UpdateScannedInfo
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.CoroutineScope
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object ApplicationModule {

    @Provides
    @Singleton
    fun provideDatabaseProvider(application: Application): DatabaseProvider {
        return DatabaseProvider(application)
    }


    @Provides
    @Singleton
    fun provideApplicationRepository(provider: DatabaseProvider): ApplicationRepository {
        return ApplicationRepositoryImpl(provider)
    }

    @Provides
    @Singleton
    fun provideApplicationUseCases(repository: ApplicationRepository): ApplicationUseCases {
        return ApplicationUseCases(
            addApplication = AddApplication(repository),
            addApplications = AddApplications(repository),
            deleteApplication = DeleteApplication(repository),
            getApplication = GetApplication(repository),
            observeApplication = ObserveApplication(repository),
            getApplications = GetApplications(repository),
            updateApplication = UpdateApplication(repository),
            checkApplicationExists = CheckApplicationExists(repository),
            getExistingPackageIds = GetExistingPackageIds(repository),
            getFilteredApplications = GetFilteredApplications(repository),
            updatePinnedStatus = UpdatePinnedStatus(repository),
            updateApplicationAccess = UpdateApplicationAccess(repository),
            handlePackageChange = HandlePackageChange(repository),
            reconcileApplications = ReconcileApplications(repository),
            setNetworkAccess = SetNetworkAccess(repository),
            updateScannedInfo = UpdateScannedInfo(repository),
            getAccessRows = GetAccessRows(repository),
            observeAccessRows = ObserveAccessRows(repository)
        )
    }

    @Provides
    @Singleton
    fun providePackageScanner(
        @ApplicationContext context: Context,
        applicationUseCases: ApplicationUseCases,
        preferencesUseCases: PreferencesUseCases,
        @ApplicationScope scope: CoroutineScope
    ): PackageScanner {
        return PackageScanner(context, applicationUseCases, preferencesUseCases, scope)
    }

    @Provides
    @Singleton
    fun provideAppIconCache(@ApplicationContext context: Context): AppIconCache {
        return AppIconCache(context)
    }
}