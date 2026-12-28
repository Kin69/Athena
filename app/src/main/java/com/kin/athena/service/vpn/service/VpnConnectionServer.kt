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

import com.kin.athena.data.service.ScreenStateManager
import com.kin.athena.data.service.ScreenManager
import android.os.PowerManager
import android.annotation.SuppressLint
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.Network
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import androidx.core.app.ServiceCompat
import com.kin.athena.BuildConfig
import com.kin.athena.service.vpn.network.util.NetworkConstants
import com.kin.athena.core.logging.Logger
import com.kin.athena.data.service.ConnectionStateManager
import com.kin.athena.data.service.NetworkManager
import com.kin.athena.core.utils.extensions.reconcileApplications
import com.kin.athena.core.utils.extensions.refreshUpdatedApplication
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.model.PackageChange
import com.kin.athena.domain.model.Settings
import com.kin.athena.service.utils.receiver.AppChangeCallback
import com.kin.athena.service.utils.receiver.AppChangeReceiver
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.firewall.handler.RuleHandler
import com.kin.athena.service.firewall.utils.FirewallStatus
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.manager.FirewallService
import com.kin.athena.service.utils.manager.StartSource
import com.kin.athena.service.utils.manager.VpnManager
import com.kin.athena.exitIfRestrictedBackup
import com.kin.athena.service.utils.notifications.showInstallNotification
import com.kin.athena.service.firewall.stats.BlockCounter
import com.kin.athena.service.firewall.stats.PauseController
import com.kin.athena.service.utils.notifications.blockedAppCount
import com.kin.athena.service.utils.notifications.serviceNotification
import androidx.core.app.NotificationManagerCompat
import kotlinx.coroutines.flow.drop
import com.kin.athena.service.utils.notifications.startForegroundForStart
import dagger.hilt.android.AndroidEntryPoint
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.*
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject
import kotlin.coroutines.coroutineContext
import com.kin.athena.domain.model.showsNotificationButtons

@AndroidEntryPoint
class VpnConnectionServer : Service(), CoroutineScope by MainScope(), AppChangeCallback, FirewallService,
    ConnectionStateManager.Listener {

    @Inject lateinit var firewallManager: FirewallManager
    @Inject lateinit var ruleManager: RuleHandler
    @Inject lateinit var applicationUseCases: ApplicationUseCases
    @Inject lateinit var preferencesUseCases: PreferencesUseCases
    @Inject lateinit var connectionStateManager: ConnectionStateManager
    @Inject @ApplicationContext lateinit var appContext: Context
    @Inject lateinit var blockCounter: BlockCounter
    @Inject lateinit var pauseController: PauseController
    @Inject lateinit var screenStateManager: ScreenStateManager


    // Set on the main thread, read and cleared by closeResources, which can run on onDestroy's cleanup thread
    @Volatile
    private var vpnInterface: ParcelFileDescriptor? = null
    private lateinit var tunnelManager: TunnelManager
    private var netGuardJob: Job? = null

    private var installedApplications: List<Application>? = null
    private val appChangeReceiver = AppChangeReceiver(this)
    private var isStoppedBySelf = false
    // Also read on the network thread (ConnectionStateManager.Listener)
    @Volatile
    private var isShuttingDown = false
    // The DNS server "Automatic (network DNS)" of the running tunnel, read at its start
    @Volatile
    private var automaticDns = false
    // Debug logs only
    private var isForeground = false
    // The service notification's settings and blocked app count, read again when the rules change
    @Volatile
    private var notifiedSettings: Settings? = null
    @Volatile
    private var notifiedBlockedApps = 0
    private var notificationJob: Job? = null
    private var screenJob: Job? = null

    fun loadApplications() {
        runBlocking {
            applicationUseCases.getApplications.execute().fold(
                ifSuccess = { apps ->
                    installedApplications = apps
                    Logger.debug { "[Vpn] Loaded ${apps.size} apps: wifiBlocked=${apps.count { !it.internetAccess }} cellBlocked=${apps.count { !it.cellularAccess }} bypass=${apps.count { it.bypassVpn }}" }
                },
                ifFailure = { Logger.error("Failed to fetch applications: ${it.message}") }
            )
        }
    }

    override fun startService(context: Context) {
        VpnManager.start(context)
    }

    override fun stopService(context: Context) {
        VpnManager.stop(context)
    }

    override fun updateLogs(enabled: Boolean) {
        ruleManager.updateLogs(enabled)
    }

    override fun updateScreen(value: Boolean) {
        ruleManager.updateScreenSetting()
    }


    override suspend fun updateDomains(progressCallback: (suspend (Int) -> Unit)?) {
        ruleManager.updateBlocklist(progressCallback)
    }

    override fun updateNotification() {
        if (!isForeground) return
        launch(Dispatchers.Default) { showServiceNotification(foreground = false, recount = true) }
    }

    override fun updateHttpSettings() {
        ruleManager.updateHttpSettings()
    }
    
    override fun updateCaptivePortalDns() {
        launch(Dispatchers.IO) {
            preferencesUseCases.loadSettings.execute().fold(
                // The DNS server itself (automatic or fixed) stays as the tunnel started
                ifSuccess = { connectionStateManager.setDnsSettings(automaticDns, it.useNetworkDnsOnCaptivePortal) },
                ifFailure = { Logger.error("Failed to load settings for the captive portal DNS: ${it.message}") }
            )
        }
    }

    // The engine's TLS server name checks: blocked domains are also blocked by the server name an app's connection
    // sends and by their addresses; servers are not held back until their name is read
    private val serverNameMode = TunnelManager.SERVER_NAME_ADDRESSES or TunnelManager.SERVER_NAME_CHECK or
        TunnelManager.SERVER_NAME_QUIC

    override fun setDnsBlocking(enabled: Boolean) {
        ruleManager.setDnsBlocking(enabled)
    }
    
    override fun isDnsBlockingEnabled(): Boolean {
        return ruleManager.isDnsBlockingEnabled()
    }


    override fun updateRules(application: Application?) {
        Logger.info("Updating firewall rules${if (application != null) " for ${application.packageID}" else ""}")
        
        runBlocking {
            loadApplications()
            showServiceNotification(foreground = false, recount = true)
        }
        
        if (::ruleManager.isInitialized) {
            val loading = ruleManager.updateAppRules(application)
            // Reset only once the new rules are loaded: an app reconnecting right after the reset must meet the new
            // rules, or its new connection is let through and never checked again (only SYNs are checked)
            launch(Dispatchers.IO) {
                loading.joinAll()
                resetForRuleUpdate(application)
            }
            Logger.info("Firewall rules updated successfully")
        } else {
            Logger.error("Attempted to update rules before ruleManager was initialized.")
        }
    }

    override fun onAppInstalled(packageName: String?) {

        packageName?.let { pkg ->
            CoroutineScope(Dispatchers.IO).launch {
                showInstallNotification(
                    pkg,
                    applicationUseCases,
                    preferencesUseCases,
                    firewallManager = firewallManager
                )
            }
        }
    }

    override fun onAppUninstalled(packageName: String?, dataRemoved: Boolean) {
        packageName?.let { pkg ->
            CoroutineScope(Dispatchers.IO).launch {
                applicationUseCases.handlePackageChange.execute(PackageChange.Removed(pkg, dataRemoved)).fold(
                    ifSuccess = { row ->
                        Logger.debug { "[Pkg] Removed $pkg dataRemoved=$dataRemoved row=${if (row == null) "deleted" else "kept"} by=vpn" }
                        // A reload only: the app is gone, so it has no connections to reset. Its uid leaves the
                        // rules, as Android gives it to another app after a reboot.
                        if (::ruleManager.isInitialized) ruleManager.updateAppRules()
                    },
                    ifFailure = { Logger.error("Failed to remove application $pkg: ${it.message}") }
                )
            }
        }
    }

    override fun onAppUpdated(packageName: String?) {
        // Same uid and rules: no connection reset and no install notification
        packageName?.let { pkg ->
            CoroutineScope(Dispatchers.IO).launch {
                val row = packageManager.refreshUpdatedApplication(pkg, applicationUseCases, by = "vpn")
                // Installed again over pm uninstall -k, or unarchived: the rules left it out while it was not installed
                if (row != null && ::ruleManager.isInitialized && ruleManager.currentUid(pkg) == null) {
                    Logger.debug { "[Pkg] $pkg is installed again, reloading the rules" }
                    ruleManager.updateAppRules()
                }
            }
        }
    }

    override fun onBind(intent: Intent): IBinder? = null

    override fun onCreate() {
        // A full backup runs the process with the base Application: Hilt would crash in generatedComponent
        if (exitIfRestrictedBackup()) return
        super.onCreate()
        Logger.debug { "[Vpn] Server created" }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // A null intent is a restart by the system after the process was killed (START_STICKY)
        Logger.debug {
            "[Vpn] Server onStartCommand action=${intent?.action} flags=$flags startId=$startId " +
                "tunnel=${::tunnelManager.isInitialized} engine=${netGuardJob?.isActive == true} foreground=$isForeground"
        }
        if (intent == null) return onStickyRestart(startId)
        when (intent.action) {
            // A button of an install notification posted by an older version: the buttons now go to
            // InstallActionReceiver, which starts no service
            NetworkConstants.ACTION_TOGGLE_WIFI, NetworkConstants.ACTION_TOGGLE_CELLURAL -> {
                Logger.debug { "[Vpn] Ignoring ${intent.action} for ${intent.getStringExtra("packageName")}: notification of an older version" }
                if (netGuardJob == null) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
            }
            NetworkConstants.ACTION_STOP_VPN -> stopVpn()
            NetworkConstants.ACTION_START_VPN -> {
                if (startVpn(intent, startId)) return START_STICKY
            }
            NetworkConstants.ACTION_CLEAR_SESSIONS -> {
                // Sent by the client before it moves the VPN to a new tun
                Logger.debug { "[Vpn] clearSessions cause=ACTION_CLEAR_SESSIONS" }
                clearSessions()
                // Never stop a running server here. Only an instance created just for this intent has nothing to do.
                if (!::tunnelManager.isInitialized) {
                    Logger.debug { "[Vpn] stopSelf($startId) after ACTION_CLEAR_SESSIONS: no tunnel in this instance" }
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
            }
        }
        // Only a started engine is brought back after a death
        return if (netGuardJob != null) START_STICKY else START_NOT_STICKY
    }

    /**
     * Android restarted this sticky foreground service after the process died, and the tunnel died with it. It often
     * restarts only this one (the client's started state can be dropped while the app is idle), so bring the VPN back
     * through the client: a plain start, or startForegroundService if Android refuses it in the background. The client
     * ignores it if its own sticky restart already brought the VPN back.
     */
    private fun onStickyRestart(startId: Int): Int {
        launch(Dispatchers.IO) {
            val wasRunning = preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { it.firewallRunning },
                ifFailure = {
                    Logger.error("Failed to load settings: ${it.message}")
                    false
                }
            )
            val refusal = when {
                !wasRunning -> "was-off"
                !firewallManager.mayRestartAfterDeath() -> "restart-limit"
                else -> null
            }
            val requested = refusal == null && VpnManager.start(appContext, StartSource.STICKY)
            Logger.debug { "[Vpn] start source=${StartSource.STICKY.tag} by=server result=${refusal ?: if (requested) "client-requested" else "refused"}" }
            if (refusal == "restart-limit") Logger.warn("VPN died too often, staying off until the user starts it.")
            if (!requested) {
                withContext(Dispatchers.Main) {
                    if (netGuardJob == null) {
                        isStoppedBySelf = true
                        stopSelf(startId)
                    }
                }
            }
        }
        return START_STICKY
    }

    /**
     * Resets all TCP connections and frees all sessions. The packet thread does it, this returns at once.
     */
    fun clearSessions() {
        try {
            if (isShuttingDown) {
                Logger.warn("Cannot clear sessions: VPN is shutting down")
                return
            }
            
            if (::tunnelManager.isInitialized) {
                tunnelManager.clearSessions()
            } else {
                Logger.warn("TunnelManager not initialized for session clearing")
            }
        } catch (e: Exception) {
            Logger.error("Error clearing sessions: ${e.message}", e)
        }
    }

    /**
     * Follows the screen while the tunnel runs. Only new connections meet the screen-off rule, so when the screen turns
     * off the running ones are reset: the apps' next ones are blocked until it is on again.
     */
    private fun followScreen() {
        // The broadcasts tell only changes: started with the screen off (a boot, a restart), it is off already
        val isOn = getSystemService(PowerManager::class.java)?.isInteractive != false
        screenStateManager.updateScreenStatus(if (isOn) ScreenManager.SCREEN_ON else ScreenManager.SCREEN_OFF)
        screenJob?.cancel()
        screenJob = launch(Dispatchers.Default) {
            screenStateManager.screenStatus.collect { status ->
                if (status != ScreenManager.SCREEN_OFF) return@collect
                val type = connectionStateManager.getCurrentConnectionType()
                if (!ruleManager.blocksWhenScreenOff(type)) return@collect
                Logger.debug { "[Vpn] clearSessions cause=screen off, $type is blocked" }
                clearSessions()
            }
        }
    }

    // After a rule update: one app changed, so only its connections are reset; otherwise all of them
    private fun resetForRuleUpdate(application: Application?) {
        try {
            if (isShuttingDown || !::tunnelManager.isInitialized) {
                Logger.debug { "[Vpn] Rule update without a running tunnel, no sessions to reset" }
            } else if (application != null) {
                // The uid the rules were just loaded with: the caller's copy of the row can hold an old one
                val uid = ruleManager.currentUid(application.packageID)
                if (uid == null) {
                    Logger.debug { "[Vpn] Rule update for ${application.packageID}: not installed, no connections to reset" }
                } else {
                    Logger.debug { "[Vpn] Rule update for ${application.packageID}: resetting the TCP connections of uid $uid (rules loaded)" }
                    tunnelManager.resetSessions(intArrayOf(uid))
                }
            } else {
                Logger.debug { "[Vpn] clearSessions cause=rule update app=all (rules loaded)" }
                tunnelManager.clearSessions()
            }
        } catch (e: Exception) {
            Logger.debug(e) { "[Vpn] Resetting sessions for rule update failed" }
        }
    }

    // ConnectionStateManager.Listener, network thread
    override fun onUnderlyingNetworkLost(lost: Network) {
        // Every upstream socket on the lost network is dead: reset the apps' connections now, so they reconnect on
        // the next network at once instead of waiting for a timeout
        Logger.debug { "[Vpn] Network change kind=lost: $lost is gone, resetting all TCP connections and freeing all sessions" }
        clearSessions()
    }

    // ConnectionStateManager.Listener, network thread
    override fun onUnderlyingNetworkSwitched(previous: Network?, network: Network, type: NetworkManager.ConnectionType, changedAt: Long): Boolean {
        // The old network still works, but Android stops using it: after a short linger it black-holes the
        // connections on it without telling anyone. Every TCP connection opened before the change was connect()ed on
        // it, so reset those now; the apps reconnect on the new network. Connections opened since keep running,
        // except those of apps blocked on the new network type. UDP follows the default network by itself.
        val uids = ruleManager.blockedUids(type)
        Logger.debug {
            "[Vpn] Network change kind=switch: ${previous ?: "none"} -> $network ($type), " +
                "${if (previous != null) "resetting the TCP connections opened before the change and" else "keeping sessions,"} " +
                "resetting the TCP connections of ${uids.size} uids blocked on $type${if (uids.isNotEmpty()) ": ${uids.joinToString(",")}" else ""}"
        }
        if (isShuttingDown || !::tunnelManager.isInitialized) return false
        if (previous != null) tunnelManager.resetSessionsBefore(changedAt)
        if (uids.isNotEmpty()) tunnelManager.resetSessions(uids)
        // The engine reports the written RSTs to ConnectionStateManager.onResetBeforeDone
        return previous != null
    }

    // ConnectionStateManager.Listener, network thread
    override fun onNetworkDns(network: Network?, dns: InetAddress?, captive: Boolean) {
        ruleManager.setCaptiveSignIn(captive)
        if (isShuttingDown || !::tunnelManager.isInitialized) return
        tunnelManager.setNetworkDns(dns, network?.networkHandle ?: 0L, captive)
    }


    // False if the start was dropped
    private fun startVpn(intent: Intent, startId: Int): Boolean {
        val vpnInterfaceFd = intent.getIntExtra("vpnInterfaceFd", -1)
        Logger.debug { "[Vpn] Server startVpn fd=$vpnInterfaceFd tunnelBefore=${::tunnelManager.isInitialized} engineBefore=${netGuardJob?.isActive == true}" }
        if (vpnInterfaceFd != -1) {
            // Started by startForegroundService: foreground before the apps are read (5 s on Android 8), then the
            // notification with the app counts replaces it
            startForegroundForStart()
            if (!VpnConnectionClient.takeServerStart(vpnInterfaceFd)) {
                dropStart(vpnInterfaceFd, startId)
                return false
            }
            runBlocking {
                loadApplications()
                showServiceNotification(foreground = true, recount = true)
            }
            isForeground = true
            startNotificationUpdates()
            Logger.debug { "[Vpn] Server in the foreground" }

            // The client moved the VPN to a new tun: the engine of the previous start still runs here on the previous one.
            // End it and close that tun first, or every new start leaks the old engine's thread, native context, NAT
            // sockets and tun.
            val previousEngine = netGuardJob
            if (::tunnelManager.isInitialized) endPreviousEngine()

            vpnInterface = ParcelFileDescriptor.adoptFd(vpnInterfaceFd)
            vpnInterface?.let {
                initializeVpnComponents(it, intent.getBooleanExtra(NetworkConstants.EXTRA_FORWARD_IPV6, false))
                // Before the engine loads the rules: a change after that reaches the server
                firewallManager.onVpnServerStarted(this)
                startVpnCoroutines(it, previousEngine)
                appChangeReceiver.register(this)
            } ?: run {
                Logger.error("Invalid VPN interface file descriptor received. Service is stopping.")
                stopSelf()
            }
        } else {
            Logger.debug { "[Vpn] START_VPN without an fd, nothing started" }
            // Also started by startForegroundService
            startForegroundForStart()
            dropStart(vpnInterfaceFd, startId)
            return false
        }
        return true
    }

    /**
     * Ends a START_VPN that must not run, after its startForeground: one without a tun, or one the client gave up
     * before this server took it (the client stopped or was destroyed right after it sent the start). A given-up start
     * is the client's stop: closes the tun and stops this server, unless a newer start is waiting.
     */
    private fun dropStart(vpnInterfaceFd: Int, startId: Int) {
        Logger.debug { "[Vpn] Server dropping START_VPN fd=$vpnInterfaceFd startId=$startId engine=${netGuardJob != null}" }
        if (vpnInterfaceFd != -1) {
            try {
                ParcelFileDescriptor.adoptFd(vpnInterfaceFd).close()
            } catch (e: IOException) {
                Logger.error("Error closing the tun of a dropped start: ${e.localizedMessage}", e)
            }
        }
        // An engine of an earlier start keeps the foreground until the server stops
        if (netGuardJob == null) {
            isForeground = false
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        }
        if (vpnInterfaceFd != -1 || netGuardJob == null) stopSelf(startId)
    }

    private fun initializeVpnComponents(vpnInterface: ParcelFileDescriptor, forwardIpv6: Boolean) {
        // Get DNS servers from settings
        val settings = runBlocking {
            preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { it },
                ifFailure = {
                    Logger.debug { "[Vpn] Settings not loaded (${it.message}), using the default DNS server" }
                    null
                }
            )
        }
        automaticDns = settings?.useNetworkDns ?: false
        // Automatic: the network's own DNS server answers (ConnectionStateManager), this one only on a network without
        // one
        val dnsServerV4 = if (automaticDns) NetworkConstants.DNS_SERVERS[0].ipv4Primary else settings?.dnsServer1 ?: "9.9.9.9"
        val captivePortalDns = settings?.useNetworkDnsOnCaptivePortal ?: true
        Logger.debug { "[Vpn] Upstream DNS v4=${if (automaticDns) "automatic (network DNS), fallback " else ""}$dnsServerV4, network DNS on captive portals=$captivePortalDns" }
        // Before the tunnel follows its network (startVpnCoroutines): set on the same thread, in order
        connectionStateManager.setDnsSettings(automaticDns, captivePortalDns)

        // Initialize TunnelManager with the injected RuleHandler and user's DNS server
        tunnelManager = TunnelManager(ruleManager, dnsServerV4, forwardIpv6, serverNameMode)
        Logger.debug { "[Vpn] Server name checks: mode $serverNameMode" }
        // The DNS of a captive network is set again once ConnectionStateManager sees one
        ruleManager.setCaptiveSignIn(false)
        // A DNS server on the LAN the user chose (a Pi-hole) says nothing about the internet connection, so its silence
        // must not make Android drop a working Wi-Fi. The network's own one (automatic) forwards to the internet, and
        // Android's own data stall detection counts its timeouts too.
        if (!automaticDns && isLanAddress(dnsServerV4)) {
            Logger.debug { "[Vpn] Not reporting unanswered DNS to Android: DNS server $dnsServerV4 is a LAN address" }
        } else {
            tunnelManager.upstreamDnsListener = connectionStateManager::onUpstreamDns
        }
        tunnelManager.resetBeforeListener = connectionStateManager::onResetBeforeDone
        tunnelManager.socketProtector = { fd -> VpnConnectionClient.protectSocket(fd) }

        if (!tunnelManager.initialize()) {
            Logger.error("Failed to initialize Tunnel Manager")
            stopSelf()
            return
        }

        Logger.info("Tunnel Manager initialized successfully")
    }


    // A numeric private, link-local, loopback or carrier-grade NAT address. Never resolves a name.
    private fun isLanAddress(address: String): Boolean {
        if (address.isEmpty() || !address.all { it.isDigit() || it in "abcdefABCDEF.:" }) return false
        return try {
            val inet = InetAddress.getByName(address)
            val bytes = inet.address
            inet.isSiteLocalAddress || inet.isLinkLocalAddress || inet.isLoopbackAddress || inet.isAnyLocalAddress ||
                (bytes.size == 4 && bytes[0].toInt() and 0xff == 100 && bytes[1].toInt() and 0xc0 == 64) ||
                (bytes.size == 16 && bytes[0].toInt() and 0xfe == 0xfc)
        } catch (e: Exception) {
            false
        }
    }

    private fun startVpnCoroutines(tun: ParcelFileDescriptor, previousEngine: Job?) {
        // Follow the default network from now on, before the first packet is checked
        connectionStateManager.start(this)
        launch { if (::firewallManager.isInitialized) { firewallManager.update(FirewallStatus.ONLINE) } }
        launch(Dispatchers.IO) {
            // Apps uninstalled or reinstalled while Athena was not listening. The rules do not depend on it (they
            // take each uid from the package manager), the stored rows do.
            packageManager.reconcileApplications(applicationUseCases, by = "vpn-start")
            ruleManager.updateAppRules()
        }
        
        // Start Tunnel Manager VPN processing. The native engine logs everything in debug builds; release builds keep
        // only warnings and errors.
        val logLevel = if (BuildConfig.DEBUG) Log.VERBOSE else Log.WARN
        tunnelManager.start(logLevel)
        
        followScreen()

        val engine = tunnelManager
        netGuardJob = launch(Dispatchers.IO) {
            val startedAt = SystemClock.uptimeMillis()
            try {
                // The engine keeps its tun in a global, which the previous one clears when it ends
                withTimeoutOrNull(TUN_CLOSE_TIMEOUT_MS) { previousEngine?.join() }
                // No packet is read before the rules are loaded: a blocked app's would pass
                ruleManager.updateAppRules().joinAll()
                Logger.info("Starting Tunnel Manager packet processing")
                Logger.debug { "[Vpn] Tunnel thread started on fd=${tun.fd} (${Thread.currentThread().name}), rules loaded after ${SystemClock.uptimeMillis() - startedAt} ms" }
                engine.run(tun.fd)
                Logger.debug { "[Vpn] Tunnel thread ended after ${SystemClock.uptimeMillis() - startedAt} ms" }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error("Tunnel Manager processing error: ${e.message}", e)
            }
        }
    }


    // Ends the engine of an earlier start of this instance (tunnelManager initialized) before a new one starts
    private fun endPreviousEngine() {
        Logger.debug { "[Vpn] Server startVpn: ending the previous engine (${if (netGuardJob?.isCompleted == false) "running" else "ended"}) and its tun first" }
        netGuardJob?.cancel()
        tunnelManager.stop()
        tunnelManager.release()
        closeTunAfterEngine()
        netGuardJob = null
    }

    private fun closeResources() {
        // The job is already cancelled here (stopVpn cancels the scope), so isActive is false while the loop still runs
        Logger.debug { "[Vpn] Closing resources: engine=${if (netGuardJob?.isCompleted == false) "running" else "ended"} tunnel=${::tunnelManager.isInitialized}" }
        isShuttingDown = true
        connectionStateManager.stop(this)
        // The next tunnel starts with the blocklists until its network is found captive
        ruleManager.setCaptiveSignIn(false)
        netGuardJob?.cancel()
        if (::tunnelManager.isInitialized) {
            tunnelManager.stop()
            tunnelManager.release()
        }
        closeTunAfterEngine()
    }

    /**
     * Closes the tun once the engine's loop has ended (review d2): the loop can still be finishing an iteration that
     * writes to the tun after jni_stop/jni_done, and a closed fd number can already belong to another file or socket.
     * The loop ends within milliseconds of jni_stop; if it does not, the tun is closed after [TUN_CLOSE_TIMEOUT_MS]
     * anyway, so the VPN never stays up.
     */
    private fun closeTunAfterEngine() {
        val tun = vpnInterface ?: return
        vpnInterface = null
        val job = netGuardJob
        val closed = AtomicBoolean(false)
        val requestedAt = SystemClock.uptimeMillis()
        val close = { why: String ->
            if (closed.compareAndSet(false, true)) {
                try {
                    tun.close()
                    Logger.debug { "[Vpn] Closed the tun ${SystemClock.uptimeMillis() - requestedAt} ms after the stop: $why" }
                } catch (e: IOException) {
                    Logger.error("Error closing the tun: ${e.localizedMessage}", e)
                }
            }
        }
        if (job == null || job.isCompleted) {
            close("the engine loop had already ended")
            return
        }
        job.invokeOnCompletion { close("the engine loop ended") }
        Handler(Looper.getMainLooper()).postDelayed({ close("the engine loop did not end within $TUN_CLOSE_TIMEOUT_MS ms") }, TUN_CLOSE_TIMEOUT_MS)
    }

    override fun onDestroy() {
        super.onDestroy()
        Logger.debug { "[Vpn] Server destroyed: stoppedBySelf=$isStoppedBySelf tunnel=${::tunnelManager.isInitialized} engine=${netGuardJob?.isActive == true} foreground=$isForeground" }
        isForeground = false
        if (::firewallManager.isInitialized) firewallManager.onVpnServerStopped(this)
        if (::connectionStateManager.isInitialized) connectionStateManager.stop(this)

        // Immediately stop foreground to prevent timeout exception
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            stopForeground(true)
        }

        // Do cleanup in background to avoid blocking main thread
        if (!isStoppedBySelf) {
            Thread {
                try {
                    stopVpn()
                } catch (e: Exception) {
                    Logger.error("Error during service cleanup: ${e.message}", e)
                }
            }.start()
        }
    }


    private fun stopVpn() {
        Logger.debug { "[Vpn] Server stopVpn by ${Logger.caller()}: status=${if (::firewallManager.isInitialized) firewallManager.rulesLoaded.value.name() else "?"}" }
        appChangeReceiver.unregister(this)
        if (::firewallManager.isInitialized) {
            if (firewallManager.rulesLoaded.value.name() == FirewallStatus.ONLINE.name()) {
                firewallManager.update(FirewallStatus.OFFLINE)
                coroutineContext.cancel()
                // A pause ends with the firewall, the day's count is kept
                pauseController.resume()
                blockCounter.save()
                try {
                    closeResources()
                } catch (e: IOException) {
                    Logger.error("Error closing resources: ${e.localizedMessage}", e)
                }

                // stopForeground is now called in onDestroy() to prevent timeout
                Logger.info("Vpn server is stopped")
                isStoppedBySelf = true
                stopSelf()
            } else {
                Logger.debug { "[Vpn] Server not ONLINE, nothing stopped" }
            }
        } else {
            Logger.warn("Vpn server is not running")
        }
    }

    /**
     * The service notification: the foreground notification of a start ([foreground]), else posted over it. With
     * [recount] the settings and the blocked apps are read again (a start or a rule change); otherwise only the blocked
     * count and the pause are new.
     */
    @SuppressLint("MissingPermission")
    private suspend fun showServiceNotification(foreground: Boolean, recount: Boolean) {
        if (recount || notifiedSettings == null) {
            val settings = preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { it },
                ifFailure = {
                    Logger.error("Failed to load settings: ${it.message}")
                    null
                }
            ) ?: return
            notifiedSettings = settings
            notifiedBlockedApps = blockedAppCount(installedApplications.orEmpty(), settings, packageManager)
        }
        val blockedToday = blockCounter.blockedToday()
        val pausedUntil = pauseController.pausedUntil.value
        Logger.debug { "[Vpn] Service notification: blocked today=$blockedToday apps=$notifiedBlockedApps paused=${pausedUntil != 0L} foreground=$foreground" }
        val settings = notifiedSettings ?: return
        val notification = serviceNotification(settings, notifiedBlockedApps, blockedToday, pausedUntil, buttons = settings.showsNotificationButtons())
        if (foreground) startForeground(2, notification) else NotificationManagerCompat.from(this).notify(2, notification)
    }

    /** Keeps the notification's blocked count current, at most once a [NOTIFICATION_REFRESH_MS], and follows the pause. */
    private fun startNotificationUpdates() {
        notificationJob?.cancel()
        notificationJob = launch(Dispatchers.Default) {
            launch {
                pauseController.pausedUntil.drop(1).collect {
                    showServiceNotification(foreground = false, recount = false)
                }
            }
            var shown = blockCounter.blockedToday()
            while (isActive) {
                delay(NOTIFICATION_REFRESH_MS)
                val blocked = blockCounter.blockedToday()
                if (blocked != shown) {
                    shown = blocked
                    showServiceNotification(foreground = false, recount = false)
                }
            }
        }
    }

    private companion object {
        // The service notification's blocked count is updated at most this often
        const val NOTIFICATION_REFRESH_MS = 60_000L
        // closeTunAfterEngine: the longest wait for the engine's loop to end before the tun is closed anyway
        const val TUN_CLOSE_TIMEOUT_MS = 2_000L
    }
}


