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

import android.app.AppOpsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import android.os.UserManager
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
import com.kin.athena.service.shizuku.ShizukuFirewallController
import com.kin.athena.service.vpn.network.util.NetworkConstants
import com.kin.athena.service.vpn.service.VpnConnectionClient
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

/** Why VPN mode cannot start: Android did not give Athena the VPN permission, and why when that is known. */
sealed class VpnBlock {
    /** Android's VPN dialog was cancelled. */
    data object Refused : VpnBlock()
    /** Another app is the Always-on VPN, so Android lets no other app start a VPN. [appName] null when it is not known. */
    data class AlwaysOn(val appName: String?) : VpnBlock()
    /** The device admin or the work profile does not allow VPN apps (DISALLOW_CONFIG_VPN). */
    data object Restricted : VpnBlock()
    /** The system has no VPN dialog to show (no activity for VpnService.prepare()'s intent). */
    data object NoDialog : VpnBlock()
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
    /** Builds the service notification again from the saved settings (the app lock or its buttons changed). */
    fun updateNotification() {}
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

    // Why the user's last VPN start could not get Android's VPN permission; Home shows it until a VPN start works
    private val _vpnBlock = MutableStateFlow<VpnBlock?>(null)
    val vpnBlock: StateFlow<VpnBlock?> = _vpnBlock.asStateFlow()


    init {
        updateService()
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

    // The VPN server while it runs, which registers itself however it was started. The injected vpnService is a plain
    // object made by FirewallModule, not the Service: it has no tunnel, so a rule change sent to it could not reset anything.
    @Volatile
    private var vpnServer: FirewallService? = null

    fun onVpnServerStarted(server: FirewallService) {
        Logger.debug { "[Fw] VPN server registered" }
        vpnServer = server
    }

    fun onVpnServerStopped(server: FirewallService) {
        // Not a newer one
        if (vpnServer === server) vpnServer = null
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

    // Only the VPN server shows these buttons, and only the running one can post its notification again
    fun updateNotification() {
        Logger.debug { "[Fw] updateNotification mode=${firewallStateManager.mode} vpnServer=${vpnServer != null}" }
        if (firewallStateManager.mode == FirewallMode.VPN) vpnServer?.updateNotification()
    }

    fun updateHttpSettings() {
        Logger.debug { "[Fw] updateHttpSettings service=${currentService.value?.javaClass?.simpleName}" }
        currentService.value?.updateHttpSettings()
    }

    fun updateCaptivePortalDns() {
        Logger.debug { "[Fw] updateCaptivePortalDns service=${currentService.value?.javaClass?.simpleName}" }
        // Without a running VPN there is nothing to update: it reads the setting when it starts
        if (firewallStateManager.mode == FirewallMode.VPN) vpnServer?.updateCaptivePortalDns() else currentService.value?.updateCaptivePortalDns()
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

    fun updateFirewallRules(application: Application?) {
        Logger.debug { "[Fw] updateFirewallRules ${application?.packageID ?: "all"} vpnServer=${vpnServer != null} by ${Logger.caller()}" }
        if (firewallStateManager.mode == FirewallMode.SHIZUKU) {
            // The controller applies the whole app list, whether or not the firewall is on yet
            shizukuController.requestReconcile("rules")
        } else if (firewallStateManager.mode == FirewallMode.ROOT) {
            rootFirewall.updateRules(application)
        } else {
            // The running server reloads the rules and then resets the changed app's connections
            vpnServer?.updateRules(application) ?: Logger.warn("Rules not updated: the VPN does not run, it loads them when it starts.")
            // Exclude is part of the tun: a changed list needs a new one
            VpnConnectionClient.onAppRulesChanged()
        }
    }

    fun setFirewallMode(mode: FirewallMode) {
        Logger.debug { "[Fw] setFirewallMode ${firewallStateManager.mode} -> $mode" }
        // Another mode takes over: the Shizuku firewall removes its blocks, which would stay under it
        if (mode != FirewallMode.SHIZUKU && shizukuController.wanted.value) shizukuController.setWanted(false)
        // The same for root: its rules would stay under the other mode
        if (mode != FirewallMode.ROOT && firewallStateManager.mode == FirewallMode.ROOT) rootFirewall.leave()
        if (mode != FirewallMode.VPN) setVpnBlock(null)
        firewallStateManager.mode = mode
        updateService()
    }

    /** Root mode was turned off in Settings: its rules go, whatever the shield shows. */
    fun leaveRoot() = rootFirewall.leave()

    /** Shizuku mode was turned off in Settings: its blocks and Private DNS go, also while the shield shows OFF. */
    fun leaveShizuku() {
        if (shizukuController.wanted.value) shizukuController.setWanted(false)
    }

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

    /**
     * Root mode after an update from 1.80, which did not save whether it ran: starts the service without turning the
     * firewall on. It keeps 1.80's rules (replaced by the current ones) if they are in force, and removes them if not.
     */
    fun resumeRoot(source: StartSource): Boolean {
        Logger.debug { "[Fw] resumeRoot source=${source.tag}" }
        return RootConnectionService.resume(context, source)
    }

    fun stopFirewall() {
        Logger.debug { "[Fw] stopFirewall mode=${firewallStateManager.mode} status=${_rulesLoaded.value.name()} by ${Logger.caller()}" }
        // Off by the user: nothing brings it back by itself (app update, restart after a crash)
        setRunning(false)
        updateService()
        currentService.value?.stopService(context) ?: Logger.warn("Service not available for stop.")
    }
    
    /**
     * The system revoked the VPN (Settings > VPN > Disconnect, or another VPN app took over): VpnConnectionClient stops
     * the server. Nothing starts it again until the user turns the firewall on.
     */
    fun onVpnRevoked() {
        Logger.debug { "[Fw] VPN revoked: mode=${firewallStateManager.mode} status=${_rulesLoaded.value.name()}" }
        if (firewallStateManager.mode != FirewallMode.VPN) return
        setRunning(false)
    }

    // The last firewallRunning write: each write waits for the previous one, so the last call wins
    private var runningWrite: Job? = null

    // Restarts after process death allowed in this process, decided once for both VPN services
    private val restartMutex = Mutex()
    private var restartAllowed: Boolean? = null

    /**
     * Saves whether the firewall should run (Settings.firewallRunning): an app update and a sticky restart follow it.
     * Any start or stop also settles a run state that 1.80 left unknown (Settings.firewallRunningUnknown).
     */
    fun setRunning(running: Boolean) = saveState { settings ->
        if (settings.firewallRunning != running) Logger.debug { "[Fw] firewallRunning=$running" }
        // A stop is not a process death
        settings.copy(firewallRunning = running, firewallRunningUnknown = false, ipv6Starts = if (running) settings.ipv6Starts else "")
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

    // This process's entry in Settings.ipv6Starts: it is alive, so its entry is not a death
    @Volatile
    private var ownIpv6Start: Long? = null

    /**
     * The VPN runs with IPv6 on. Remembered in Settings.ipv6Starts until it stops, see [mayUseIpv6]: one entry per
     * process, the newest, however many new tuns excluding apps or a setting makes.
     */
    fun onIpv6Start() {
        val previous = ownIpv6Start
        val now = SystemClock.elapsedRealtime()
        ownIpv6Start = now
        saveState { settings ->
            settings.copy(ipv6Starts = (recentTimes(settings.ipv6Starts) - setOfNotNull(previous) + now).joinToString(","))
        }
    }

    /**
     * False, and IPv6 is turned off, when the process died [MAX_IPV6_DEATHS] times in [RESTART_WINDOW_MS] while the VPN
     * ran with it ([ipv6Starts] is Settings.ipv6Starts).
     */
    fun mayUseIpv6(ipv6Starts: String): Boolean {
        if ((recentTimes(ipv6Starts) - setOfNotNull(ownIpv6Start)).size < MAX_IPV6_DEATHS) return true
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
    fun isAlwaysOnApp(): Boolean? = alwaysOnVpnApp()?.let { it == context.packageName }

    /** The Always-on VPN app's package, "" when there is none, null when apps may not read the setting (12 and later). */
    private fun alwaysOnVpnApp(): String? = try {
        Settings.Secure.getString(context.contentResolver, "always_on_vpn_app") ?: ""
    } catch (e: SecurityException) {
        Logger.debug { "[Fw] always_on_vpn_app is not readable: ${e.message}" }
        null
    }

    private fun isAlwaysOnLockdown(): Boolean? = try {
        Settings.Secure.getInt(context.contentResolver, "always_on_vpn_lockdown", 0) == 1
    } catch (e: SecurityException) {
        null
    }

    fun setVpnBlock(block: VpnBlock?) {
        if (_vpnBlock.value != block) Logger.debug { "[Fw] VPN block ${_vpnBlock.value} -> $block by ${Logger.caller()}" }
        _vpnBlock.value = block
    }

    /**
     * What keeps Android's VPN dialog from giving consent, known before it is shown: VPN apps are not allowed, or
     * another app is the Always-on VPN. Its package is readable up to Android 11; later only lockdown ("Block
     * connections without VPN") is, which only an Always-on app has. Only for an app without VPN consent: Athena is not
     * that app then. Null when nothing is known to block.
     */
    fun vpnBlockBeforeConsent(): VpnBlock? {
        if (context.getSystemService(UserManager::class.java)?.hasUserRestriction(UserManager.DISALLOW_CONFIG_VPN) == true) {
            return VpnBlock.Restricted
        }
        val alwaysOn = alwaysOnVpnApp()
        val lockdown = isAlwaysOnLockdown()
        Logger.debug { "[Fw] Before VPN consent: alwaysOn=${alwaysOn ?: "unreadable"} lockdown=$lockdown otherVpn=${isOtherVpnActive()}" }
        return when {
            alwaysOn == null && lockdown == true -> VpnBlock.AlwaysOn(otherVpnAppsWithConsent().singleOrNull()?.let { appName(it) })
            !alwaysOn.isNullOrEmpty() && alwaysOn != context.packageName -> VpnBlock.AlwaysOn(appName(alwaysOn))
            else -> null
        }
    }

    /**
     * Why Android's VPN dialog came back without consent. [unseen]: it closed before anyone could answer it, as Android's
     * dialog does when another app is the Always-on VPN. From 12 on that app cannot be read, but it needs VPN consent
     * itself: an unseen dialog with other apps holding VPN consent is taken for Always-on, named when only one has it.
     */
    fun vpnBlockAfterRefusal(unseen: Boolean): VpnBlock {
        vpnBlockBeforeConsent()?.let { return it }
        if (!unseen || alwaysOnVpnApp() != null) return VpnBlock.Refused
        val consented = otherVpnAppsWithConsent()
        Logger.debug { "[Fw] VPN dialog closed unseen, other VPN apps with consent: $consented" }
        return if (consented.isEmpty()) VpnBlock.Refused else VpnBlock.AlwaysOn(consented.singleOrNull()?.let { appName(it) })
    }

    /** Packages of the other VPN apps that Android lets start a VPN without asking (OP_ACTIVATE_VPN). */
    private fun otherVpnAppsWithConsent(): List<String> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return emptyList()
        return try {
            val appOps = context.getSystemService(AppOpsManager::class.java) ?: return emptyList()
            context.packageManager.queryIntentServices(Intent(VpnService.SERVICE_INTERFACE), 0)
                .map { it.serviceInfo.applicationInfo }
                .distinctBy { it.packageName }
                .filter { it.packageName != context.packageName }
                .filter { appOps.unsafeCheckOpNoThrow(OPSTR_ACTIVATE_VPN, it.uid, it.packageName) == AppOpsManager.MODE_ALLOWED }
                .map { it.packageName }
        } catch (e: Exception) {
            Logger.warn("VPN apps with consent not readable: ${e.message}")
            emptyList()
        }
    }

    private fun appName(packageName: String): String = try {
        val packageManager = context.packageManager
        packageManager.getApplicationLabel(packageManager.getApplicationInfo(packageName, 0)).toString()
    } catch (e: PackageManager.NameNotFoundException) {
        packageName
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
        Logger.debug { "[Fw] setDnsBlocking enabled=$enabled mode=${firewallStateManager.mode}" }
        currentService.value?.setDnsBlocking(enabled) ?: Logger.warn("Service not available for DNS blocking.")
    }

    fun isDnsBlockingEnabled(): Boolean {
        return currentService.value?.isDnsBlockingEnabled() ?: false
    }

    companion object {
        private const val MAX_RESTARTS = 3
        private const val MAX_IPV6_DEATHS = 2
        private const val RESTART_WINDOW_MS = 5 * 60 * 1000L
        // AppOpsManager.OPSTR_ACTIVATE_VPN, a system API
        private const val OPSTR_ACTIVATE_VPN = "android:activate_vpn"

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
