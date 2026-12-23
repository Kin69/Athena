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

package com.kin.athena.di.firewall

import android.content.Context
import android.os.Build
import com.kin.athena.data.service.ConnectionStateManager
import com.kin.athena.data.service.NetworkManager
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.networkFilter.NetworkFilterUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.presentation.screens.settings.subSettings.dns.root.HostsManager
import com.kin.athena.service.firewall.handler.RuleHandler
import com.kin.athena.service.root.nflog.NflogManager
import com.kin.athena.service.root.RootFirewall
import com.kin.athena.service.root.RootWatch
import com.kin.athena.service.root.dns.RootDnsFilter
import com.kin.athena.service.shizuku.AndroidShizukuPlatform
import com.kin.athena.service.shizuku.AppShizukuRuleStore
import com.kin.athena.service.shizuku.PrivateDnsController
import com.kin.athena.service.shizuku.ShizukuClient
import com.kin.athena.service.shizuku.ShizukuConnectionService
import com.kin.athena.service.shizuku.ShizukuFirewallController
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.manager.FirewallStateManager
import com.kin.athena.service.vpn.service.VpnConnectionClient
import com.kin.athena.service.vpn.service.VpnConnectionServer
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import javax.inject.Singleton


@Module
@InstallIn(SingletonComponent::class)
object FirewallModule {
    @Provides
    @Singleton
    fun provideFirewallState(): FirewallStateManager {
        return FirewallStateManager()
    }

    @Provides
    @Singleton
    fun provideRootFirewall(
        @ApplicationContext context: Context,
        applicationUseCases: ApplicationUseCases,
        preferencesUseCases: PreferencesUseCases,
        networkFilterUseCases: NetworkFilterUseCases,
        networkLogger: NflogManager,
        ruleHandler: RuleHandler,
        hostsManager: HostsManager,
        dnsFilter: RootDnsFilter,
        rootWatch: RootWatch,
        @RulesModule.ApplicationScope scope: CoroutineScope
    ): RootFirewall {
        return RootFirewall(context, applicationUseCases, preferencesUseCases, networkFilterUseCases, networkLogger, ruleHandler, hostsManager, dnsFilter, rootWatch, scope)
    }

    @Provides
    @Singleton
    fun provideVpnConnection(
        ruleHandler: RuleHandler,
        applicationUseCases: ApplicationUseCases,
        preferencesUseCases: PreferencesUseCases,
        @ApplicationContext context: Context,
        ): VpnConnectionServer {
        return VpnConnectionServer().apply {
            this.ruleManager = ruleHandler
            this.applicationUseCases = applicationUseCases
            this.preferencesUseCases = preferencesUseCases
            appContext = context
        }
    }

    @Provides
    @Singleton
    fun provideShizukuFirewallController(
        @ApplicationContext context: Context,
        applicationUseCases: ApplicationUseCases,
        preferencesUseCases: PreferencesUseCases,
        @RulesModule.ApplicationScope scope: CoroutineScope
    ): ShizukuFirewallController {
        val platform = AndroidShizukuPlatform(context, applicationUseCases, preferencesUseCases, scope)
        val controller = ShizukuFirewallController(
            link = ShizukuClient(context),
            store = AppShizukuRuleStore(context, applicationUseCases, preferencesUseCases),
            platform = platform,
            scope = scope,
            io = Dispatchers.IO,
            sdkInt = Build.VERSION.SDK_INT
        )
        platform.onPackageChanged = { controller.requestReconcile("package-$it") }
        platform.onWifiChanged = { controller.onWifiChanged() }
        return controller
    }

    @Provides
    @Singleton
    fun providePrivateDnsController(
        @ApplicationContext context: Context,
        preferencesUseCases: PreferencesUseCases,
        shizukuController: ShizukuFirewallController,
        @RulesModule.ApplicationScope scope: CoroutineScope
    ): PrivateDnsController {
        return PrivateDnsController(context, preferencesUseCases, shizukuController, scope, Dispatchers.IO)
    }

    @Provides
    @Singleton
    fun provideShizukuService(
        applicationUseCases: ApplicationUseCases,
        preferencesUseCases: PreferencesUseCases,
        @ApplicationContext context: Context,
        networkFilterUseCases: com.kin.athena.domain.usecase.networkFilter.NetworkFilterUseCases,
        logUseCases: com.kin.athena.domain.usecase.log.LogUseCases,
        shizukuController: ShizukuFirewallController
    ): ShizukuConnectionService {
        return ShizukuConnectionService().apply {
            this.applicationUseCases = applicationUseCases
            this.preferencesUseCases = preferencesUseCases
            this.appContext = context
            this.networkFilterUseCases = networkFilterUseCases
            this.logUseCases = logUseCases
            this.shizukuController = shizukuController
        }
    }


    @Provides
    @Singleton
    fun provideFirewallManager(
        firewallStateManager: FirewallStateManager,
        @ApplicationContext context: Context,
        rootFirewall: RootFirewall,
        vpnService: VpnConnectionServer,
        shizukuService: ShizukuConnectionService,
        shizukuController: ShizukuFirewallController,
        preferencesUseCases: PreferencesUseCases,
        @RulesModule.ApplicationScope externalScope: CoroutineScope
    ): FirewallManager {
        val firewallManager = FirewallManager(firewallStateManager, context, rootFirewall, vpnService, shizukuService, shizukuController, preferencesUseCases, externalScope)
        shizukuService.firewallManager = firewallManager
        return firewallManager
    }
}
