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

package com.kin.athena.service.utils.manager

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.IBinder
import android.os.SystemClock
import android.provider.Settings
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import com.kin.athena.core.logging.Logger
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.service.firewall.utils.FirewallStatus
import com.kin.athena.service.root.RootFirewall
import com.kin.athena.service.root.service.RootConnectionService
import com.kin.athena.service.shizuku.ShizukuConnectionService
import com.kin.athena.service.shizuku.ShizukuFirewallController
import com.kin.athena.service.vpn.network.util.NetworkConstants
import com.kin.athena.service.vpn.service.VpnConnectionClient
import com.kin.athena.service.vpn.service.VpnConnectionServer
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject
import javax.inject.Singleton

enum class FirewallMode {
    ROOT,
    VPN,
    SHIZUKU,
}

/**
 * Who started the firewall. [foreground]: a broadcast receiver in the background (boot, app update), where only
 * startForegroundService is allowed on every version, so the service calls startForeground first thing.
 */
enum class StartSource(val tag: String, val foreground: Boolean) {
    USER("user", false),
    BOOT("boot", true),
    UPDATE("update", true),
    ALWAYS_ON("always-on", false),
    STICKY("sticky", false);

    companion object {
        fun of(tag: String?): StartSource = entries.firstOrNull { it.tag == tag } ?: USER
    }
}

interface FirewallService {
    fun updateRules(application: Application?)
    fun startService(context: Context)
    fun stopService(context: Context)
    fun updateLogs(enabled: Boolean)
    fun updateScreen(value: Boolean)
    suspend fun updateDomains(progressCallback: (suspend (Int) -> Unit)? = null)
    fun updateHttpSettings()
    fun updateCaptivePortalDns()
    fun setDnsBlocking(enabled: Boolean)
    fun isDnsBlockingEnabled(): Boolean
}

@Singleton
class FirewallStateManager @Inject constructor() {
    var mode: FirewallMode = FirewallMode.VPN
}

@Singleton
class FirewallManager @Inject constructor(
    private val firewallStateManager: FirewallStateManager,
    @ApplicationContext private val context: Context,
    private val rootFirewall: RootFirewall,
    private val vpnService: FirewallService,
    private val shizukuService: FirewallService,
    private val shizukuController: ShizukuFirewallController,
    private val preferencesUseCases: PreferencesUseCases,
    private val externalScope: CoroutineScope
) {

    private val _rulesLoaded: MutableStateFlow<FirewallStatus> = MutableStateFlow(FirewallStatus.OFFLINE)
    val rulesLoaded: StateFlow<FirewallStatus> get() = _rulesLoaded.asStateFlow()


    var currentService: MutableState<FirewallService?> = mutableStateOf(null)


    init {
        updateService()
        bindService()
        followShizuku()
        followRoot()
    }

    // In root mode the shield shows what the kernel holds, as RootFirewall reads it back. After process death the mode
    // comes from Settings, not from the default (VPN).
    private fun followRoot() {
        externalScope.launch {
            preferencesUseCases.loadSettings.execute().fold(
                ifSuccess = { settings ->
                    if (settings.useRootMode == true && firewallStateManager.mode == FirewallMode.VPN) {
                        Logger.debug { "[Fw] Root mode in Settings, mode ${firewallStateManager.mode} -> ROOT" }
                        firewallStateManager.mode = FirewallMode.ROOT
                        updateService()
                    }
                },
                ifFailure = {}
            )
            rootFirewall.status.collect { if (firewallStateManager.mode == FirewallMode.ROOT) update(it) }
        }
    }

    /**
     * In Shizuku mode the shield shows what the kernel enforces, as the Shizuku controller reads it back. Also after a
     * process start, when the mode would otherwise be the default (VPN) until the user taps the shield.
     */
    private fun followShizuku() {
        externalScope.launch {
            shizukuController.state.collect { state ->
                if (shizukuController.wanted.value && firewallStateManager.mode != FirewallMode.SHIZUKU) {
                    Logger.debug { "[Fw] Shizuku firewall wanted, mode ${firewallStateManager.mode} -> SHIZUKU" }
                    firewallStateManager.mode = FirewallMode.SHIZUKU
                    updateService()
                }
                if (firewallStateManager.mode == FirewallMode.SHIZUKU) update(state.toFirewallStatus())
            }
        }
    }

    private fun updateService() {
        currentService.value = when(firewallStateManager.mode) {
            FirewallMode.ROOT -> rootFirewall
            FirewallMode.VPN -> vpnService
            FirewallMode.SHIZUKU -> shizukuService
        }
    }

    private var isServiceBound: Boolean = false

    // The running VpnConnectionServer, from its binder. The injected vpnService is a plain object made by
    // FirewallModule, not the Service: it has no tunnel, so a rule change sent to it could not reset anything.
    @Volatile
    private var boundVpnServer: VpnConnectionServer? = null

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(className: ComponentName, service: IBinder) {
            Logger.debug { "[Fw] Bound to ${className.shortClassName} mode=${firewallStateManager.mode}" }
            updateService()
            boundVpnServer = (service as? VpnConnectionServer.VpnConnection)?.service
            isServiceBound = true
        }

        override fun onServiceDisconnected(componentName: ComponentName) {
            Logger.debug { "[Fw] Service ${componentName.shortClassName} disconnected (process died?)" }
            boundVpnServer = null
            isServiceBound = false
        }
    }

    fun updateScreen(value: Boolean) {
        Logger.debug { "[Fw] updateScreen value=$value service=${currentService.value?.javaClass?.simpleName}" }
        currentService.value?.updateScreen(value)
    }

    fun updateLogs(enabled: Boolean) {
        Logger.debug { "[Fw] updateLogs enabled=$enabled service=${currentService.value?.javaClass?.simpleName}" }
        currentService.value?.updateLogs(enabled)
    }

    suspend fun updateDomains(progressCallback: (suspend (Int) -> Unit)? = null) {
        Logger.debug { "[Fw] updateDomains service=${currentService.value?.javaClass?.simpleName}" }
        currentService.value?.updateDomains(progressCallback)
    }

    fun updateHttpSettings() {
        Logger.debug { "[Fw] updateHttpSettings service=${currentService.value?.javaClass?.simpleName}" }
        currentService.value?.updateHttpSettings()
    }

    fun updateCaptivePortalDns() {
        Logger.debug { "[Fw] updateCaptivePortalDns service=${currentService.value?.javaClass?.simpleName}" }
        currentService.value?.updateCaptivePortalDns()
    }

    fun updateIpv6() {
        Logger.debug { "[Fw] updateIpv6 mode=${firewallStateManager.mode}" }
        VpnConnectionClient.onIpv6SettingChanged()
    }

    fun update(state: FirewallStatus) {
        // Progress updates while loading are not logged
        if (_rulesLoaded.value.name() != state.name()) {
            Logger.debug { "[Fw] Status ${_rulesLoaded.value.name()} -> ${state.name()} by ${Logger.caller()}" }
        }
        _rulesLoaded.value = state
    }

    private fun bindService() {
        try {
            val intent = when (firewallStateManager.mode) {
                // RootFirewall is in this process: nothing to bind
                FirewallMode.ROOT -> return
                FirewallMode.VPN -> Intent(context, VpnConnectionServer::class.java)
                FirewallMode.SHIZUKU -> Intent(context, ShizukuConnectionService::class.java)
            }
            val bound = context.bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
            Logger.debug { "[Fw] bindService(${intent.component?.shortClassName}) mode=${firewallStateManager.mode} -> $bound" }
        } catch (e: IllegalArgumentException) {
            Logger.debug("Cannot bind service: ${e.message}")
        }
    }

    private fun unbindService() {
        Logger.debug { "[Fw] unbindService bound=$isServiceBound" }
        if (isServiceBound) {
            context.unbindService(serviceConnection)
            boundVpnServer = null
            isServiceBound = false
        }
    }

    fun updateFirewallRules(application: Application?) {
        Logger.debug { "[Fw] updateFirewallRules ${application?.packageID ?: "all"} bound=$isServiceBound by ${Logger.caller()}" }
        if (firewallStateManager.mode == FirewallMode.SHIZUKU) {
            // The controller applies the whole app list, whether or not the firewall is on yet
            shizukuController.requestReconcile("rules")
        } else if (firewallStateManager.mode == FirewallMode.ROOT) {
            rootFirewall.updateRules(application)
        } else if (isServiceBound) {
            // In VPN mode the running server reloads the rules and then resets the changed app's connections
            val service = if (firewallStateManager.mode == FirewallMode.VPN) boundVpnServer ?: currentService.value else currentService.value
            service?.updateRules(application) ?: Logger.warn("Cannot update rules: Service is not bound.")
        } else {
            Logger.warn("Cannot update rules: Service is not bound.")
        }
    }

    fun setFirewallMode(mode: FirewallMode) {
        Logger.debug { "[Fw] setFirewallMode ${firewallStateManager.mode} -> $mode" }
        // Another mode takes over: the Shizuku firewall removes its blocks, which would stay under it
        if (mode != FirewallMode.SHIZUKU && shizukuController.wanted.value) shizukuController.setWanted(false)
        // The same for root: its rules would stay under the other mode
        if (mode != FirewallMode.ROOT && firewallStateManager.mode == FirewallMode.ROOT) rootFirewall.leave()
        firewallStateManager.mode = mode
        updateService()
    }

    /** Root mode was turned off in Settings: its rules go, whatever the shield shows. */
    fun leaveRoot() = rootFirewall.leave()

    /** Debug: removes Athena's root rules, also any an earlier version left. */
    fun clearRoot() {
        setRunning(false)
        rootFirewall.clear()
    }

    /**
     * Starts the firewall in the current mode. Returns false if Android refused the start. [source] other than USER:
     * a start without the user (boot, app update), which must not crash or fail silently in the background.
     */
    fun startFirewall(source: StartSource = StartSource.USER): Boolean {
        Logger.debug { "[Fw] startFirewall mode=${firewallStateManager.mode} source=${source.tag} status=${_rulesLoaded.value.name()} by ${Logger.caller()}" }
        updateService()
        bindService()
        setRunning(true)
        return when {
            source == StartSource.USER -> {
                currentService.value?.startService(context) ?: Logger.warn("Service not available for start.")
                true
            }
            firewallStateManager.mode == FirewallMode.VPN -> VpnManager.start(context, source)
            firewallStateManager.mode == FirewallMode.ROOT -> RootConnectionService.start(context, source)
            else -> {
                Logger.warn("Firewall not started (source=${source.tag}): ${firewallStateManager.mode} mode needs the app")
                false
            }
        }
    }

    fun stopFirewall() {
        Logger.debug { "[Fw] stopFirewall mode=${firewallStateManager.mode} status=${_rulesLoaded.value.name()} by ${Logger.caller()}" }
        // Off by the user: nothing brings it back by itself (app update, restart after a crash)
        setRunning(false)
        updateService()
        unbindService()
        currentService.value?.stopService(context) ?: Logger.warn("Service not available for stop.")
    }
    
    /**
     * The system revoked the VPN (Settings > VPN > Disconnect, or another VPN app took over). Unbinds the VPN server,
     * as stopFirewall does, so it can stop: VpnConnectionClient then stops it, and the server ends the engine, closes
     * the tun and sets the status OFFLINE. Nothing starts it again until the user turns the firewall on.
     */
    fun onVpnRevoked() {
        Logger.debug { "[Fw] VPN revoked: mode=${firewallStateManager.mode} status=${_rulesLoaded.value.name()} bound=$isServiceBound" }
        if (firewallStateManager.mode != FirewallMode.VPN) return
        setRunning(false)
        unbindService()
    }

    // The last firewallRunning write: each write waits for the previous one, so the last call wins
    private var runningWrite: Job? = null

    // Restarts after process death allowed in this process, decided once for both VPN services
    private val restartMutex = Mutex()
    private var restartAllowed: Boolean? = null

    /** Saves whether the firewall should run (Settings.firewallRunning): an app update and a sticky restart follow it. */
    fun setRunning(running: Boolean) = saveState { settings ->
        if (settings.firewallRunning != running) Logger.debug { "[Fw] firewallRunning=$running" }
        // A stop is not a process death
        settings.copy(firewallRunning = running, ipv6Starts = if (running) settings.ipv6Starts else "")
    }

    @Synchronized
    private fun saveState(transform: (com.kin.athena.domain.model.Settings) -> com.kin.athena.domain.model.Settings) {
        val previous = runningWrite
        runningWrite = externalScope.launch(Dispatchers.IO) {
            previous?.join()
            preferencesUseCases.updateSettings.execute(transform).fold(
                ifSuccess = {},
                ifFailure = { Logger.error("Failed to save the firewall state: ${it.message}") }
            )
        }
    }

    /** The VPN runs with IPv6 on. Remembered in Settings.ipv6Starts until it stops, see [mayUseIpv6]. */
    fun onIpv6Start() = saveState { settings ->
        settings.copy(ipv6Starts = (recentTimes(settings.ipv6Starts) + SystemClock.elapsedRealtime()).joinToString(","))
    }

    /**
     * False, and IPv6 is turned off, when the process died [MAX_IPV6_DEATHS] times in [RESTART_WINDOW_MS] while the VPN
     * ran with it ([ipv6Starts] is Settings.ipv6Starts).
     */
    fun mayUseIpv6(ipv6Starts: String): Boolean {
        if (recentTimes(ipv6Starts).size < MAX_IPV6_DEATHS) return true
        Logger.warn("The VPN died too often with IPv6 on, turning IPv6 off.")
        saveState { it.copy(allowIpv6 = false, ipv6Starts = "") }
        return false
    }

    private fun recentTimes(times: String): List<Long> {
        val now = SystemClock.elapsedRealtime()
        return times.split(",").mapNotNull { it.toLongOrNull() }.filter { now - it in 0 until RESTART_WINDOW_MS }
    }

    /** Waits until the firewall state given to [setRunning] so far is saved. */
    suspend fun awaitRunningSaved() {
        synchronized(this) { runningWrite }?.join()
    }

    /**
     * At most [MAX_RESTARTS] restarts after process death in [RESTART_WINDOW_MS]: a crash on every start would
     * otherwise restart the VPN forever. Kept in Settings.vpnRestartTimes because the process dies each time.
     */
    suspend fun mayRestartAfterDeath(): Boolean = restartMutex.withLock {
        restartAllowed?.let { return@withLock it }
        val now = SystemClock.elapsedRealtime()
        var recent = 0
        var allowed = true
        preferencesUseCases.updateSettings.execute { settings ->
            val times = recentTimes(settings.vpnRestartTimes)
            recent = times.size
            allowed = times.size < MAX_RESTARTS
            if (allowed) settings.copy(vpnRestartTimes = (times + now).joinToString(",")) else settings
        }.fold(
            ifSuccess = {},
            ifFailure = { Logger.error("Failed to save the VPN restart: ${it.message}") }
        )
        Logger.debug { "[Fw] Restart after process death: recent=$recent max=$MAX_RESTARTS allowed=$allowed" }
        restartAllowed = allowed
        allowed
    }

    /** A start that is not a restart after process death: the restart limit starts over. */
    fun resetRestartLimit() {
        externalScope.launch(Dispatchers.IO) {
            preferencesUseCases.updateSettings.execute { settings ->
                if (settings.vpnRestartTimes.isEmpty()) settings else settings.copy(vpnRestartTimes = "")
            }.fold(
                ifSuccess = {},
                ifFailure = { Logger.error("Failed to reset the VPN restart limit: ${it.message}") }
            )
        }
    }

    /**
     * True if Athena is the Always-on VPN app, which the system starts itself. Null when Android does not let apps
     * read the setting (12 and later).
     */
    fun isAlwaysOnApp(): Boolean? = try {
        Settings.Secure.getString(context.contentResolver, "always_on_vpn_app") == context.packageName
    } catch (e: SecurityException) {
        Logger.debug { "[Fw] always_on_vpn_app is not readable: ${e.message}" }
        null
    }

    /** Who started the VPN that runs in this process, null when none runs. */
    fun vpnStartedBy(): StartSource? = VpnConnectionClient.runningSince

    /**
     * True while another app's VPN carries Athena's own traffic. Athena excludes itself from its own VPN, so this is
     * never Athena's tunnel, and a VPN of another user or profile does not apply to Athena. A start without the user
     * must then not call VpnService.prepare(), which would take the VPN over from that app.
     */
    fun isOtherVpnActive(): Boolean {
        if (VpnConnectionClient.runningSince != null) return false
        val connectivityManager = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val network = connectivityManager.activeNetwork ?: return false
        return connectivityManager.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }

    fun setDnsBlocking(enabled: Boolean) {
        Logger.debug { "[Fw] setDnsBlocking enabled=$enabled bound=$isServiceBound" }
        if (isServiceBound || firewallStateManager.mode == FirewallMode.ROOT) {
            currentService.value?.setDnsBlocking(enabled) ?: Logger.warn("Cannot set DNS blocking: Service is not bound.")
        } else {
            Logger.warn("Cannot set DNS blocking: Service is not bound.")
        }
    }
    
    fun isDnsBlockingEnabled(): Boolean {
        return if (isServiceBound || firewallStateManager.mode == FirewallMode.ROOT) {
            currentService.value?.isDnsBlockingEnabled() ?: false
        } else {
            Logger.warn("Cannot get DNS blocking status: Service is not bound.")
            false
        }
    }

    companion object {
        private const val MAX_RESTARTS = 3
        private const val MAX_IPV6_DEATHS = 2
        private const val RESTART_WINDOW_MS = 5 * 60 * 1000L

        /**
         * Starts a firewall service for [source], false if Android refused. A [StartSource.foreground] source uses
         * startForegroundService at once; any other tries a plain start first (no notification flicker) and falls
         * back to startForegroundService when Android refuses it in the background. The extra
         * [NetworkConstants.EXTRA_START_FOREGROUND] tells the service to call startForeground.
         */
        fun startFirewallService(context: Context, intent: Intent, source: StartSource): Boolean {
            intent.putExtra(NetworkConstants.EXTRA_START_SOURCE, source.tag)
            if (!source.foreground) {
                try {
                    val started = context.startService(intent) != null
                    Logger.debug { "[Fw] startService(${intent.component?.shortClassName}) source=${source.tag} -> $started" }
                    return started
                } catch (e: IllegalStateException) {
                    // BackgroundServiceStartNotAllowedException on 12+ is an IllegalStateException too
                    Logger.warn("Background start refused, starting ${intent.component?.shortClassName} in the foreground: ${e.message}")
                }
            }
            return try {
                intent.putExtra(NetworkConstants.EXTRA_START_FOREGROUND, true)
                ContextCompat.startForegroundService(context, intent)
                Logger.debug { "[Fw] startForegroundService(${intent.component?.shortClassName}) source=${source.tag}" }
                true
            } catch (e: IllegalStateException) {
                Logger.error("Failed to start ${intent.component?.shortClassName} (source=${source.tag}): ${e.message}", e)
                false
            } catch (e: SecurityException) {
                Logger.error("Failed to start ${intent.component?.shortClassName} (source=${source.tag}): ${e.message}", e)
                false
            }
        }
    }
}
