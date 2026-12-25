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

package com.kin.athena.domain.model

import android.os.Build
import com.kin.athena.presentation.navigation.routes.HomeRoutes
import com.kin.athena.service.vpn.network.util.NetworkConstants

data class Settings(
    // Hidden
    val isFirstTimeRunning: Boolean = true,
    // The ad lists were offered once, by the first setup in VPN mode, see HomeViewModel.addDefaultAdLists
    val defaultAdListsOffered: Boolean = false,
    // Written by the firewall services: whether it should run (an app update and a restart after process death bring
    // it back) and its restarts after process death (elapsedRealtime, comma separated)
    val firewallRunning: Boolean = false,
    val vpnRestartTimes: String = "",
    // Settings from 1.80, which did not save firewallRunning, in root or Shizuku mode: the firewall's first reconcile
    // reads it from the kernel (1.80's rules or chain still in force) and clears this
    val firewallRunningUnknown: Boolean = false,
    // Written by the VPN: its starts with IPv6 on that did not end in a stop (elapsedRealtime, comma separated), and the
    // Android build (Build.FINGERPRINT) that let IPv6 around it
    val ipv6Starts: String = "",
    val ipv6LeakBuild: String = "",
    // Written by the root firewall: its rules may be in the kernel, and the boot (BOOT_COUNT) they were applied in
    val rootRulesInstalled: Boolean = false,
    val rootBootId: String = "",

    //Privacy
    var screenProtection: Boolean = false,
    val blockPort80: Boolean = false,

    //Lock
    var defaultRoute: String = HomeRoutes.Home.route,
    var passcode: String? = null,
    var fingerprint: Boolean = false,
    var pattern: String? = null,
    val lockImmediately: Boolean = true,
    // With an app lock on: the firewall notification still shows Pause filtering and Stop firewall
    val notificationButtonsWhenLocked: Boolean = false,

    //Behaviour
    val logs: Boolean = false,
    val showSystemPackages: Boolean = false,
    val showOfflinePackages: Boolean = false,
    val wiFiDefault: Boolean = true,
    val cellularDefault: Boolean = true,
    val startOnBoot: Boolean = true,

    //Network
    val ipv4: String = NetworkConstants.VPN_ADDRESS,
    // On for new installs where the VPN can filter it (Android 11+: 7-10 do not tell who owns an IPv6 connection)
    val allowIpv6: Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R,
    val allowLocal: Boolean = true,
    val blockWifiWhenScreenOff: Boolean = false,
    val blockCellularWhenScreenOff: Boolean = false,
    val permanentNotification: Boolean = false,
    // DNS server "Automatic (network DNS)": the network's own DNS servers. Installs from before it keep their fixed
    // server (SettingsRepositoryImpl's migration writes false for them).
    val useNetworkDns: Boolean = true,
    val dnsServer1: String = NetworkConstants.DNS_SERVERS[0].ipv4Primary,
    val dnsServer2: String = NetworkConstants.DNS_SERVERS[0].ipv4Secondary,
    val dnsServer1v6: String = NetworkConstants.DNS_SERVERS[0].ipv6Primary,
    val dnsServer2v6: String = NetworkConstants.DNS_SERVERS[0].ipv6Secondary,
    val useNetworkDnsOnCaptivePortal: Boolean = true,
    val networkSpeedMonitor: Boolean = false,

    //Root
    val useRootMode: Boolean? = null,
    
    //Shizuku
    val useShizukuMode: Boolean? = null,
    // Written by the Shizuku firewall: the app ids it denied on Android's firewall chain (comma separated; null until
    // its first apply), and whether it found the chain off before turning it on
    val shizukuOwnedAppIds: String? = null,
    val shizukuChainFoundOff: Boolean = false,
    // The app ids it put on the metered deny (blocked on mobile data only) and handed to the Wi-Fi watcher
    val shizukuMeteredAppIds: String? = null,
    val shizukuWifiAppIds: String? = null,
    // Filtering in Shizuku mode goes through Android's Private DNS: the DNS-over-TLS hostname the user entered, else the
    // preset of the Filtering switches that are on (comma separated PrivateDnsPresets.Category names)
    val privateDnsCustomHost: String = "",
    val privateDnsCategories: String = "",
    // Written by the Private DNS filter: the hostname Athena set (null while it manages none), the user's Private DNS
    // mode and hostname from before (restored when filtering ends), and whether the user changed Private DNS in
    // Android's settings since
    val privateDnsApplied: String? = null,
    val privateDnsPreviousMode: String? = null,
    val privateDnsPreviousHost: String? = null,
    val privateDnsOverridden: Boolean = false,

    // Themes
    val automaticTheme: Boolean = true,
    val darkTheme: Boolean = false,
    val useDynamicIcons: Boolean = false,
    var dynamicTheme: Boolean = false,
    var amoledTheme: Boolean = false,
    var customColor: Int = -7896468, // SYSTEM_COLORS (0xFF87826C): no accent picked, the system's colours
    // Written by the theme: the night mode and splash theme last given to the system (WindowTheme.kt), not backed up
    val appliedWindowTheme: String? = null,
    var showDialog: Boolean = true,

    // Notifications
    val sendNotificationOnInstall: Boolean = false,

    // Nflog
    val PID: Int = 0,

    // DNS Blocking
    val autoUpdateEnabled: Boolean = true,
    val autoUpdateInterval: Long = 24 * 60 * 60 * 1000L,
    val premiumUnlocked: Boolean = false,
)

/** A passcode, pattern or fingerprint locks the app. */
fun Settings.hasAppLock(): Boolean = passcode != null || pattern != null || fingerprint

/**
 * Whether the firewall notification shows its buttons (Pause filtering, Stop firewall). With an app lock on they would
 * turn the firewall off without it, so they are hidden unless the user allows them.
 */
fun Settings.showsNotificationButtons(): Boolean = !hasAppLock() || notificationButtonsWhenLocked
