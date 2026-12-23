/*
 * Copyright (C) 2024 Vexzure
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

package com.kin.athena.service.vpn.service

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.IpPrefix
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.kin.athena.R
import com.kin.athena.exitIfRestrictedBackup
import com.kin.athena.service.vpn.network.util.Ipv6Leak
import com.kin.athena.service.vpn.network.util.NetworkConstants
import com.kin.athena.core.logging.Logger
import com.kin.athena.data.service.ConnectionStateManager
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabase
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.manager.StartSource
import com.kin.athena.service.utils.manager.VpnBlock
import com.kin.athena.service.utils.manager.VpnManager
import com.kin.athena.service.utils.notifications.startForegroundForStart
import dagger.hilt.android.AndroidEntryPoint
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.InetAddress
import javax.inject.Inject

// The temporary foreground notification of a start while the VPN already runs: id 2 would replace the server's
private const val DUPLICATE_START_NOTIFICATION_ID = 4

@AndroidEntryPoint
class VpnConnectionClient : VpnService(), CoroutineScope by MainScope(), ConnectionStateManager.UnderlyingNetworkObserver {

    @Inject @ApplicationContext lateinit var context: Context
    @Inject lateinit var preferencesUseCases: PreferencesUseCases
    @Inject lateinit var applicationUseCases: com.kin.athena.domain.usecase.application.ApplicationUseCases
    @Inject lateinit var domainCacheService: com.kin.athena.data.cache.DomainCacheService
    @Inject lateinit var ruleDatabase: RuleDatabase
    @Inject lateinit var connectionStateManager: ConnectionStateManager
    @Inject lateinit var firewallManager: FirewallManager


    private var settings: Settings? = null
    private var isStoppedBySelf = false
    // Also read on ConnectionStateManager's network thread (onUnderlyingNetwork)
    @Volatile
    private var vpnInterface: ParcelFileDescriptor? = null
    private var fd: Int = -1
    @Volatile
    private var ipv6 = Ipv6.UNROUTED
    // The apps the current tun leaves out (Exclude), see updateTun
    private var tunExcludedApps: Set<String> = emptySet()
    private val ipv6Mutex = Mutex()
    @Volatile
    private var leakCheck: Job? = null
    private val linkChanges = MutableStateFlow(0)


    fun loadSettings() {
        runBlocking {
            preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { settings = it },
                ifFailure = { Logger.error("Failed to fetch applications: ${it.message}") }
            )
        }
    }

    override fun onCreate() {
        // A full backup runs the process with the base Application: Hilt would crash in generatedComponent
        if (exitIfRestrictedBackup()) return
        super.onCreate()
        Logger.debug { "[Vpn] Client created" }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Logger.debug {
            val alwaysOn = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) " alwaysOn=$isAlwaysOn lockdown=$isLockdownEnabled" else ""
            "[Vpn] Client onStartCommand action=${intent?.action} source=${intent?.getStringExtra(NetworkConstants.EXTRA_START_SOURCE)} " +
                "foreground=${intent?.getBooleanExtra(NetworkConstants.EXTRA_START_FOREGROUND, false)} flags=$flags startId=$startId " +
                "running=${vpnInterface != null}$alwaysOn"
        }
        // Started by startForegroundService (boot, update, a refused background start):
        // startForeground before anything else. Dropped once the server, a foreground service of its own, has taken over.
        val foregroundStart = intent?.getBooleanExtra(NetworkConstants.EXTRA_START_FOREGROUND, false) == true
        if (foregroundStart) {
            try {
                startForegroundForStart(if (vpnInterface != null) DUPLICATE_START_NOTIFICATION_ID else 2)
            } catch (e: RuntimeException) {
                Logger.error("startForeground failed: ${e.message}", e)
            }
        }
        // Null intent: Android restarted this sticky service after the process died, so the firewall was on
        val result = if (intent == null) onStickyRestart() else when (intent.action) {
            NetworkConstants.ACTION_START_VPN -> {
                val source = StartSource.of(intent.getStringExtra(NetworkConstants.EXTRA_START_SOURCE))
                // A start by the server's sticky restart keeps the restart limit; any other start resets it
                if (source != StartSource.STICKY) firewallManager.resetRestartLimit()
                loadSettings()
                startVpnIfNotRunning(source)
            }
            NetworkConstants.ACTION_STOP_VPN -> {
                stopVpn()
                START_NOT_STICKY
            }
            // Always-on VPN: the system starts the service with this action at unlock (every boot), when Always-on is
            // turned on and after an app update, with 60 s of allowlist. Not gated by "start on boot": the user chose
            // Always-on in the system settings.
            VpnService.SERVICE_INTERFACE -> {
                firewallManager.resetRestartLimit()
                loadSettings()
                startVpnIfNotRunning(StartSource.ALWAYS_ON)
            }
            else -> {
                Logger.warn("Unhandled action: ${intent.action}")
                START_STICKY
            }
        }
        if (foregroundStart) ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        return result
    }

    // The checks read and write the settings, so they run on an IO thread; the start itself runs on the main thread
    private fun onStickyRestart(): Int {
        val source = StartSource.STICKY
        launch {
            val (loaded, refusal) = withContext(Dispatchers.IO) {
                val loaded = preferencesUseCases.loadSettings.execute().fold(
                    ifSuccess = { it },
                    ifFailure = {
                        Logger.error("Failed to load settings: ${it.message}")
                        null
                    }
                )
                loaded to when {
                    loaded?.firewallRunning != true -> "was-off"
                    !firewallManager.mayRestartAfterDeath() -> "restart-limit"
                    else -> null
                }
            }
            if (refusal != null) {
                Logger.debug { "[Vpn] start source=${source.tag} result=$refusal" }
                if (refusal == "restart-limit") Logger.warn("VPN died too often, staying off until the user starts it.")
                if (vpnInterface == null) stopVpn()
            } else {
                settings = loaded
                startVpnIfNotRunning(source)
            }
        }
        return START_STICKY
    }

    /**
     * Starts the VPN with [settings] unless it runs already. A second start (Always-on and the boot start, the server's
     * sticky restart and the client's own) only logs: it never tears down or re-establishes a running VPN. A refused
     * start stops this service and the server, so no sticky service stays behind without a VPN.
     */
    private fun startVpnIfNotRunning(source: StartSource): Int {
        if (vpnInterface != null) {
            Logger.debug { "[Vpn] start source=${source.tag} result=already-running" }
            return START_STICKY
        }
        val refusal = if (source == StartSource.USER) null else when {
            // The VPN belongs to VPN mode only. In root or Shizuku mode a VPN on top would conflict.
            settings?.useRootMode == true || settings?.useShizukuMode == true -> "skipped-mode"
            // VpnService.prepare() would take the VPN over from the other app. Always-on has made Athena the VPN app.
            source != StartSource.ALWAYS_ON && firewallManager.isOtherVpnActive() -> "foreign-vpn"
            !VpnManager.permissionChecker(this) -> "no-consent"
            else -> null
        }
        if (refusal != null) {
            Logger.warn("VPN not started (source=${source.tag}): $refusal")
            Logger.debug { "[Vpn] start source=${source.tag} result=$refusal" }
            stopVpn()
            return START_NOT_STICKY
        }
        Logger.debug { "[Vpn] Client starting: no VPN interface yet, source=${source.tag}" }
        val error = try {
            // The DNS and server name checks use the rules while the VPN runs: loaded now, dropped in stopVpn
            ruleDatabase.retain(RuleDatabase.USER_VPN)
            domainCacheService.initializeGlobally()

            if (configureAndStartVpn(loadBypassApps())) null else "establish() returned null"
        } catch (e: Exception) {
            Logger.error("Error starting VPN", e)
            "${e.javaClass.simpleName}: ${e.message}"
        }
        if (error == null) {
            Logger.debug { "[Vpn] start source=${source.tag} result=started fd=$fd" }
            runningSince = source
            firewallManager.setRunning(true)
            firewallManager.setVpnBlock(null)
            return START_STICKY
        }
        Logger.warn("VPN start failed (source=${source.tag}): $error")
        // The user's tap: Home says why instead of only a red shield (no VPN permission, or another Always-on VPN app)
        if (source == StartSource.USER && !VpnManager.permissionChecker(this)) {
            firewallManager.setVpnBlock(firewallManager.vpnBlockBeforeConsent() ?: VpnBlock.Refused)
        }
        Logger.debug { "[Vpn] start source=${source.tag} result=failed ($error)" }
        // Closes a half-made interface and stops this service, so it is not left started without a VPN
        stopVpn()
        return START_NOT_STICKY
    }

    private fun configureAndStartVpn(bypassApps: List<String>): Boolean {
        val startedAt = SystemClock.uptimeMillis()
        var mode = ipv6Mode(settings)
        val tun = try {
            createVpnBuilder(mode, bypassApps).establish()
        } catch (e: Exception) {
            if (mode == Ipv6.UNROUTED) throw e
            Logger.warn("VPN not established with IPv6, trying without: ${e.message}")
            mode = Ipv6.UNROUTED
            createVpnBuilder(mode, bypassApps).establish()
        }
        Logger.debug { "[Vpn] establish() -> ${if (tun != null) "interface" else "null (not prepared or revoked)"} ipv6=$mode in ${SystemClock.uptimeMillis() - startedAt} ms" }
        return tun?.let {
            vpnInterface = it
            ipv6 = mode
            tunExcludedApps = bypassApps.toSet()
            if (mode == Ipv6.FORWARDED) firewallManager.onIpv6Start()
            // At once, and again after the changes: those during a check wait for its end
            leakCheck?.cancel()
            leakCheck = launch(Dispatchers.IO) { linkChanges.collect { checkIpv6Leak() } }
            // Only the VpnService that established the VPN can set its underlying network
            connectionStateManager.addUnderlyingNetworkObserver(this)
            protector = this
            fd = it.detachFd()
            Logger.debug { "[Vpn] Detached fd=$fd, handing it to the server" }
            startVpnServiceWithFd(fd)
            true
        } ?: run {
            Logger.error("Failed to establish VPN interface.")
            false
        }
    }

    private fun ipv6Mode(settings: Settings?): Ipv6 {
        return when {
            settings == null -> Ipv6.UNROUTED
            // Android 7-9 do not tell who owns an IPv6 connection, and 10's system_server leaks a socket per question
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && settings.allowIpv6 && firewallManager.mayUseIpv6(settings.ipv6Starts) -> Ipv6.FORWARDED
            Ipv6Leak.isUnisoc || settings.ipv6LeakBuild == Build.FINGERPRINT -> Ipv6.REFUSED
            else -> Ipv6.UNROUTED
        }
    }

    /**
     * A new tun for the running VPN when its IPv6 mode or its excluded apps changed: Android applies both only when a
     * tun is established. The server moves its engine to it. [why] is for the log.
     */
    private fun updateTun(why: String) {
        launch {
            // One at a time: the last one sees the last settings and apps
            ipv6Mutex.withLock {
                val (loaded, bypassApps) = withContext(Dispatchers.IO) {
                    preferencesUseCases.loadSettings.execute().fold(ifSuccess = { it }, ifFailure = { null }) to loadBypassApps()
                }
                // Stopped meanwhile
                if (loaded == null || vpnInterface == null || protector !== this@VpnConnectionClient) return@withLock
                val excludedChanged = bypassApps.toSet() != tunExcludedApps
                if (ipv6Mode(loaded) == ipv6 && !excludedChanged) return@withLock
                Logger.debug {
                    "[Vpn] New tun after $why: ipv6 ${ipv6}->${ipv6Mode(loaded)}, excluded apps " +
                        "${tunExcludedApps.size}->${bypassApps.size}${if (excludedChanged) " (changed)" else ""}"
                }
                // The new engine does not know the open connections: without an RST an idle one (push) looks alive
                resetConnections()
                delay(RESET_MS)
                if (vpnInterface == null || protector !== this@VpnConnectionClient) return@withLock
                settings = loaded
                try {
                    configureAndStartVpn(bypassApps)
                } catch (e: Exception) {
                    Logger.error("VPN kept without the change ($why): ${e.message}", e)
                }
            }
        }
    }

    private fun resetConnections() {
        try {
            startService(createServiceIntent(fd, NetworkConstants.ACTION_CLEAR_SESSIONS))
        } catch (e: IllegalStateException) {
            Logger.warn("Connections not reset before the new tun: ${e.message}")
        }
    }

    // ConnectionStateManager, network thread
    override fun onUnderlyingLinkChanged() {
        linkChanges.value++
    }

    // Found for a whole second: the routes of a VPN that just started or changed may not be complete
    private suspend fun checkIpv6Leak() {
        var found = 0
        repeat(LEAK_CHECKS) {
            when (Ipv6Leak.exists(settings?.ipv4 ?: return)) {
                true -> if (++found == LEAK_FOUND) return onIpv6Leak()
                false -> return
                // The VPN does not carry the traffic yet
                null -> {}
            }
            delay(LEAK_CHECK_MS)
        }
    }

    private fun onIpv6Leak() {
        Logger.warn("IPv6 gets around the VPN (ipv6=$ipv6)")
        if (ipv6 != Ipv6.UNROUTED || leakHandled) return
        leakHandled = true
        launch {
            preferencesUseCases.updateSettings.execute { it.copy(ipv6LeakBuild = Build.FINGERPRINT) }.fold(
                ifSuccess = { updateTun("IPv6 leak") },
                ifFailure = { Logger.error("Failed to save the IPv6 leak: ${it.message}") }
            )
        }
    }

    // Uses the settings loaded for this start
    private fun createVpnBuilder(ipv6: Ipv6, bypassApps: List<String>) = Builder().apply {
        val routeIpv6 = ipv6 != Ipv6.UNROUTED
        addDnsServer(NetworkConstants.VPN_DNS_ADDRESS)    // IPv4 DNS
        addAddress(settings!!.ipv4, 32)
        // An address and all of IPv6, or neither: with only one of them IPv6 can get around the VPN
        if (routeIpv6) addAddress(NetworkConstants.VPN6_ADDRESS, 128)
        // Route the traffic without Android's ingress isolation of the tun. Athena is inside its own VPN, and
        // with isolation an in-place update (an app update, or a split such as a language pack installed without
        // killing the app) can leave its uid with an IIF_MATCH rule for the tun that drops all its traffic, also the
        // engine's protected upstream sockets, until a reboot (PermissionMonitor.onPackageAdded, b/441491199).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            addRoute(NetworkConstants.ALL_TRAFFIC, 0)
            if (routeIpv6) addRoute(NetworkConstants.ALL_TRAFFIC6, 0)
            // An excluded route turns isolation off (ConnectivityService.getVpnIsolationInterface)
            excludeRoute(IpPrefix(InetAddress.getByName(NetworkConstants.ISOLATION_OFF_ROUTE), 32))
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            // Android 10-12L isolate a VPN only if it has a default route (requiresVpnIsolation; on 10 also an IPv6 one):
            // two halves route the same traffic without one
            addRoute(NetworkConstants.ALL_TRAFFIC, 1)
            addRoute(NetworkConstants.UPPER_HALF_TRAFFIC, 1)
            if (routeIpv6) {
                addRoute(NetworkConstants.ALL_TRAFFIC6, 1)
                addRoute(NetworkConstants.UPPER_HALF_TRAFFIC6, 1)
            }
        } else {
            addRoute(NetworkConstants.ALL_TRAFFIC, 0)
            if (routeIpv6) addRoute(NetworkConstants.ALL_TRAFFIC6, 0)
        }
        setMtu(NetworkConstants.MAX_PACKET_LEN)
        setBlocking(true)
        setSession(getString(R.string.app_name))
        // Athena stays inside its own VPN: the kernel's replies to the engine's NATed TCP connections are Athena's
        // packets and must be routed into the tun. The engine protects its upstream sockets instead.
        addDisallowedApplication("com.google.android.projection.gearhead")
        // Android's Wi-Fi sign-in app talks to the captive network directly, never through a VPN
        var signInApps = 0
        for (packageName in CAPTIVE_PORTAL_LOGIN_PACKAGES) {
            try {
                addDisallowedApplication(packageName)
                signInApps++
            } catch (e: PackageManager.NameNotFoundException) {
                // Not on this device
            }
        }

        // Add VPN bypass for apps that have bypassVpn=true
        bypassApps.forEach { packageName ->
            try {
                addDisallowedApplication(packageName)
                Logger.info("VPN: Bypassing VPN for $packageName")
            } catch (e: Exception) {
                Logger.error("VPN: Failed to bypass VPN for $packageName: ${e.message}")
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            // false: the VPN inherits meteredness from its underlying network (metered on mobile data, unmetered on
            // Wi-Fi), which is set explicitly on every change (onUnderlyingNetwork). true would be "always metered".
            setMetered(false)
        }
        Logger.debug {
            val routes = if (Build.VERSION.SDK_INT in Build.VERSION_CODES.Q until Build.VERSION_CODES.TIRAMISU) {
                "${NetworkConstants.ALL_TRAFFIC}/1+${NetworkConstants.UPPER_HALF_TRAFFIC}/1"
            } else {
                "${NetworkConstants.ALL_TRAFFIC}/0"
            }
            "[Vpn] Builder: address=${settings?.ipv4}/32 ipv6=$ipv6 dns=${NetworkConstants.VPN_DNS_ADDRESS} route=$routes " +
                "excluded=${if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) NetworkConstants.ISOLATION_OFF_ROUTE + "/32" else "none"} " +
                "mtu=${NetworkConstants.MAX_PACKET_LEN} disallowed=${bypassApps.size + signInApps + 1} (${bypassApps.size} bypass apps, $signInApps sign-in apps)"
        }
    }

    private fun loadBypassApps(): List<String> = runBlocking {
        applicationUseCases.getApplications.execute().fold(
            ifSuccess = { apps -> apps.filter { it.bypassVpn }.map { it.packageID } },
            ifFailure = {
                Logger.error("VPN: Failed to load apps for VPN bypass: ${it.message}")
                emptyList()
            }
        )
    }

    private fun startVpnServiceWithFd(fd: Int) {
        val intent = createServiceIntent(fd, NetworkConstants.ACTION_START_VPN)
        Logger.debug { "[Vpn] Starting the server with fd=$fd (foreground=${Build.VERSION.SDK_INT >= Build.VERSION_CODES.O})" }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ContextCompat.startForegroundService(this, intent)
        } else {
            startService(intent)
        }
        serverStartSent(fd)
    }

    private fun stopVpn(shouldStopSelf: Boolean = true) {
        Logger.debug { "[Vpn] Client stopping by ${Logger.caller()}: stopSelf=$shouldStopSelf fd=$fd interface=${vpnInterface != null}" }
        connectionStateManager.removeUnderlyingNetworkObserver(this)
        if (protector === this) protector = null
        leakCheck?.cancel()
        stopVpnService(fd)
        vpnInterface.closeSafely()
        vpnInterface = null
        runningSince = null
        // Nothing checks names until the next start
        if (::ruleDatabase.isInitialized) ruleDatabase.release(RuleDatabase.USER_VPN)
        if (shouldStopSelf) {
            isStoppedBySelf = true
            stopSelf()
        } else {
            Logger.info("Firewall was stopped, possibly by another VPN.")
        }
    }

    /**
     * ConnectionStateManager, network thread: the default network changed. The VPN declares it as its underlying
     * network, so its capabilities (transport, metered, ...) follow it and the apps get onCapabilitiesChanged for the
     * VPN at each change. Null while there is no network.
     */
    override fun onUnderlyingNetwork(network: Network?) {
        if (vpnInterface == null) {
            Logger.debug { "[Vpn] Not setting the underlying network $network: the VPN is not established" }
            return
        }
        try {
            val networks = network?.let { arrayOf(it) }
            val ok = setUnderlyingNetworks(networks)
            Logger.debug { "[Vpn] setUnderlyingNetworks(${networks?.joinToString(prefix = "[", postfix = "]") ?: "null"}) -> $ok" }
            if (!ok) Logger.warn("Could not set the VPN's underlying network $network")
        } catch (e: RuntimeException) {
            Logger.error("Could not set the VPN's underlying network $network: ${e.message}", e)
        }
    }

    private fun stopVpnService(fd: Int) {
        // Android crashes the app when a service started with startForegroundService is stopped before it called
        // startForeground (ForegroundServiceDidNotStartInTimeException), as when Android destroys this client right
        // after it started the server. The server then enters the foreground, closes the tun and stops itself.
        if (abandonPendingServerStarts()) {
            Logger.debug { "[Vpn] Not stopping the server: a start is still waiting for its startForeground, the server drops it and stops" }
            return
        }
        try {
            val intent = createServiceIntent(fd, NetworkConstants.ACTION_STOP_VPN)
            val stopped = stopService(intent)
            Logger.debug { "[Vpn] stopService(server) -> $stopped" }
        } catch (e: Exception) {
            Logger.error("Failed to stop VPN service: ${e.message}", e)
        }
    }

    private fun createServiceIntent(fd: Int, action: String) = Intent(this, VpnConnectionServer::class.java).apply {
        this.action = action
        putExtra("vpnInterfaceFd", fd)
        putExtra(NetworkConstants.EXTRA_FORWARD_IPV6, ipv6 == Ipv6.FORWARDED)
    }

    private fun ParcelFileDescriptor?.closeSafely() {
        try {
            this?.close()
        } catch (e: IOException) {
            Logger.error("Failed to close VPN interface: ${e.localizedMessage}", e)
        }
    }

    // What happens to the apps' IPv6: kept out by Android, or routed into the tun, where the engine refuses or filters it
    private enum class Ipv6 { UNROUTED, REFUSED, FORWARDED }

    companion object {
        private const val LEAK_CHECKS = 60
        private const val LEAK_CHECK_MS = 250L
        private const val LEAK_FOUND = 5
        // For the RSTs of the old tun's connections to reach the apps
        private const val RESET_MS = 100L

        // One try per process to close a leak
        @Volatile
        private var leakHandled = false

        // Android's captive portal sign-in app (AOSP and the Google mainline module)
        private val CAPTIVE_PORTAL_LOGIN_PACKAGES = listOf("com.android.captiveportallogin", "com.google.android.captiveportallogin")

        /**
         * Who started the VPN that runs in this process, null when none runs. The boot start skips when Always-on
         * was first: Android does not let apps read the Always-on setting from 12 on.
         */
        @Volatile
        var runningSince: StartSource? = null
            private set

        // The VpnService whose VPN is established, for protectSocket
        @Volatile
        private var protector: VpnConnectionClient? = null

        /**
         * Protects [fd] from Athena's VPN, so its traffic goes to the underlying network. Called by the engine on the
         * tunnel thread (TunnelManager.socketProtector). False while no VPN is established or if Android refused.
         */
        fun protectSocket(fd: Int): Boolean = protector?.protect(fd) ?: false

        /** The IPv6 switch changed: the running VPN, if any, follows it. */
        fun onIpv6SettingChanged() {
            protector?.updateTun("IPv6 setting")
        }

        /** An app's rules changed: the running VPN gets a new tun if the apps it leaves out (Exclude) changed. */
        fun onAppRulesChanged() {
            protector?.updateTun("app rules")
        }

        // The tun fds of server starts the server has not taken yet, true once the client gave the start up. Main
        // thread, and onRevoke's binder thread.
        private val pendingServerStarts = HashMap<Int, Boolean>()

        @Synchronized
        private fun serverStartSent(fd: Int) {
            pendingServerStarts[fd] = false
        }

        // Gives up the server starts not taken yet. True if one was still waiting: the server must not be stopped then.
        @Synchronized
        private fun abandonPendingServerStarts(): Boolean {
            val waiting = pendingServerStarts.filterValues { abandoned -> !abandoned }.keys
            waiting.forEach { fd -> pendingServerStarts[fd] = true }
            return waiting.isNotEmpty()
        }

        /**
         * Called by the server on the main thread, after its startForeground for the start with the tun [fd]. False if
         * the client gave that start up (it stopped or was destroyed before the server ran): the server must close
         * the tun and stop instead of starting the engine.
         */
        @Synchronized
        fun takeServerStart(fd: Int): Boolean = pendingServerStarts.remove(fd) != true
    }

    override fun onRevoke() {
        Logger.debug { "[Vpn] onRevoke: another VPN took over or the user revoked the permission" }
        // Stop following the default network at once and drop a pending underlying-network call for the dead VPN
        connectionStateManager.removeUnderlyingNetworkObserver(this)
        connectionStateManager.onVpnRevoked()
        // Then a full stop, the same as the shield OFF: stopVpn stops the server, which ends the engine loop, closes the
        // tun after it, leaves the foreground and sets the status OFFLINE.
        firewallManager.onVpnRevoked()
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        super.onDestroy()
        Logger.debug { "[Vpn] Client destroyed, stoppedBySelf=$isStoppedBySelf" }
        cancel()
        if (!isStoppedBySelf) {
            stopVpn(false)
        }
    }
}
