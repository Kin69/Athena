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

package com.kin.athena.service.shizuku

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.os.UserManager
import android.provider.Settings
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.constants.PrivateDnsPresets
import com.kin.athena.domain.model.Settings as AthenaSettings
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** What Private DNS filtering in Shizuku mode is doing, for the Filtering screen. */
sealed class PrivateDnsState {
    /** Not in Shizuku mode, the firewall is off, or no hostname is chosen */
    data object Off : PrivateDnsState()
    /** Athena may not change Private DNS yet: Shizuku has to run once to allow it */
    data object NeedsShizuku : PrivateDnsState()
    /** Shizuku ran, but Android refused Athena the permission to change Private DNS */
    data object NoPermission : PrivateDnsState()
    /** A device policy (work or school) manages Private DNS */
    data object Managed : PrivateDnsState()
    /** The user's own Private DNS [host] is kept; null: Private DNS was changed in Android's settings */
    data class OwnInUse(val host: String?, val athenaHost: String) : PrivateDnsState()
    /** Set, not confirmed on this network yet */
    data class Checking(val host: String) : PrivateDnsState()
    data class Active(val host: String) : PrivateDnsState()
    /** On Automatic: the server could not be reached on this network */
    data class Paused(val host: String) : PrivateDnsState()
    /** On Automatic while a VPN is connected: strict Private DNS and a VPN break every lookup */
    data class PausedForVpn(val host: String) : PrivateDnsState()
    /** On Automatic until Shizuku runs: nothing could take strict mode back if the server stopped answering */
    data class PausedForShizuku(val host: String) : PrivateDnsState()
}

/**
 * Filtering in Shizuku mode: Android's Private DNS (DNS over TLS, one hostname for the whole device) set to the
 * hostname the user entered or the preset of the Filtering switches, while the Shizuku firewall is on.
 *
 * Strict Private DNS has no fallback: a server that does not answer, or any VPN, takes all DNS away. Athena's process
 * can be frozen or killed at any time in Shizuku mode, so it never writes strict mode itself. It writes the hostname
 * with mode Automatic (opportunistic) and hands it to [PrivateDnsWatchdog] in the Shizuku user service, which runs as
 * shell outside Athena's process and alone decides between strict and Automatic. Whenever that watchdog cannot run
 * (Shizuku stopped, after a reboot), Athena puts the hostname back on Automatic.
 *
 * Athena lets itself write the setting once, through Shizuku (pm grant WRITE_SECURE_SETTINGS); without that grant
 * nothing is applied, so a stop or a fallback never depends on Shizuku. The user's earlier mode and hostname are saved
 * before the first write and put back when filtering ends (firewall off, another mode), unless someone changed
 * Private DNS since. A hostname the user set themselves is not replaced without their tap. Every trigger asks for one
 * run of a single worker.
 */
class PrivateDnsController(
    private val context: Context,
    private val preferencesUseCases: PreferencesUseCases,
    private val shizuku: ShizukuFirewallController,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher
) {

    private val _state = MutableStateFlow<PrivateDnsState>(PrivateDnsState.Off)
    val state: StateFlow<PrivateDnsState> = _state.asStateFlow()

    private val connectivityManager = context.getSystemService(ConnectivityManager::class.java)
    private val signal = Channel<String>(Channel.UNLIMITED)
    private val replace = AtomicBoolean(false)
    private val filterChanged = AtomicBoolean(false)
    private val requested = AtomicLong(0)
    private val done = MutableStateFlow(0L)
    private var attached = false
    private var attachedAt = 0L

    // Worker only
    private var watching = false
    private var timer: Job? = null
    // Since when the user service is awaited (Shizuku up, the firewall binding it)
    private var awaitingSince = 0L

    // Main thread: the last state the network callback reported, so only changes wake the worker
    private var lastNetworkKey: String? = null

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = onNetwork()
        override fun onLost(network: Network) = onNetwork()
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = onNetwork()
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = onNetwork()
    }

    private val settingObserver = object : ContentObserver(Handler(Looper.getMainLooper())) {
        override fun onChange(selfChange: Boolean) = request("setting")
    }

    /** Starts the worker and follows the Shizuku firewall. Once, from Application.onCreate in the main process. */
    fun attach() {
        if (attached) return
        attached = true
        attachedAt = SystemClock.elapsedRealtime()
        scope.launch(io) { worker() }
        scope.launch(io) {
            shizuku.awaitLoaded()
            shizuku.wanted.collect { request("shizuku") }
        }
        // The user service coming and going: the permission is granted through it, and it watches strict mode
        scope.launch(io) {
            shizuku.state.map { it::class }.distinctUntilChanged().collect { request("shizuku-state") }
        }
    }

    /** Any thread. [reason] is for the debug log. */
    fun request(reason: String) {
        requested.incrementAndGet()
        signal.trySend(reason)
    }

    /** Runs once now and waits for it: the periodic check and the boot, where the process may freeze right after. */
    suspend fun runNow(reason: String) {
        val ticket = requested.incrementAndGet()
        signal.trySend(reason)
        done.first { it >= ticket }
    }

    /** The user changed the hostname or the switches: a Private DNS changed in Android's settings is replaced again. */
    fun onFilterChanged() {
        filterChanged.set(true)
        request("filter")
    }

    /** The user chose Athena's hostname over their own Private DNS. */
    fun replaceOwn() {
        replace.set(true)
        request("replace")
    }

    private suspend fun worker() {
        shizuku.awaitLoaded()
        for (first in signal) {
            val reasons = mutableSetOf(first)
            // A burst (network callbacks, both settings) becomes one run
            delay(DEBOUNCE_MS)
            while (true) reasons += signal.tryReceive().getOrNull() ?: break
            val upTo = requested.get()
            try {
                runOnce(reasons.joinToString(","))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error("[PrivateDns] run why=$reasons failed: ${e.message}", e)
            }
            done.value = maxOf(done.value, upTo)
        }
    }

    private suspend fun runOnce(why: String) {
        val settings = load() ?: return
        val filtering = settings.useShizukuMode == true && shizuku.wanted.value
        val desired = if (filtering) desiredHost(settings) else null
        var current = read()
        var applied = settings.privateDnsApplied
        var overridden = settings.privateDnsOverridden
        val force = replace.getAndSet(false)
        if (filterChanged.getAndSet(false) || force) overridden = false
        val backend = shizuku.userService()
        Logger.debug { "[PrivateDns] run why=$why filtering=$filtering desired=$desired applied=$applied current=$current service=${backend != null}" }

        // Changed by the user or another app: theirs now, not restored and not fought over
        if (applied != null) {
            val athenas = current.host == applied && (current.mode == MODE_HOSTNAME || current.mode == MODE_OPPORTUNISTIC)
            val status = if (athenas && backend != null) watch(backend, applied, settings, current.mode) else null
            if (!athenas || status == PrivateDnsWatchdog.STATUS_CHANGED) {
                Logger.warn("[PrivateDns] Private DNS was changed outside Athena: $current")
                backend?.let { watch(it, null, settings, null) }
                save { it.copy(privateDnsApplied = null, privateDnsPreviousMode = null, privateDnsPreviousHost = null, privateDnsOverridden = true) }
                applied = null
                overridden = !force
            }
        }

        if (desired == null) {
            if (applied != null) {
                // The watchdog first, so it does not take the restore for a change
                backend?.let { watch(it, null, settings, null) }
                restore(settings)
            }
            // The next start applies the filter again
            if (settings.privateDnsOverridden || overridden) save { it.copy(privateDnsOverridden = false) }
            setWatching(false)
            publish(PrivateDnsState.Off)
            return
        }
        setWatching(true)
        if (isManaged()) {
            publish(PrivateDnsState.Managed)
            return
        }

        if (applied != desired) {
            val ownHost = current.host.takeIf { current.mode == MODE_HOSTNAME && !it.isNullOrEmpty() && it != desired }
            if (applied == null && !force && (ownHost != null || overridden)) {
                if (overridden != settings.privateDnsOverridden) save { it.copy(privateDnsOverridden = overridden) }
                publish(PrivateDnsState.OwnInUse(ownHost, desired))
                return
            }
            // Without the grant a stop or a fallback would need Shizuku, which may be gone by then
            if (!ensurePermission(backend)) {
                publish(if (backend == null) PrivateDnsState.NeedsShizuku else PrivateDnsState.NoPermission)
                return
            }
            // Saved before writing, so a process death in between still restores the user's setting
            val saved = save {
                if (applied == null) {
                    it.copy(privateDnsApplied = desired, privateDnsPreviousMode = current.mode, privateDnsPreviousHost = current.host,
                        privateDnsOverridden = false)
                } else {
                    it.copy(privateDnsApplied = desired, privateDnsOverridden = false)
                }
            }
            if (!saved) return
            // Never strict from here: only the watchdog turns strict on
            if (!write(MODE_OPPORTUNISTIC, desired)) {
                Logger.warn("[PrivateDns] $desired not written")
                publish(PrivateDnsState.NoPermission)
                return
            }
            Logger.debug { "[PrivateDns] set $desired on Automatic (was $current), the watchdog decides on strict" }
            current = Current(MODE_OPPORTUNISTIC, desired)
            if (backend != null) watch(backend, null, settings, null)
        }

        // The previous mode and host as saved now, for the uninstall restore
        val status = backend?.let { watch(it, desired, load() ?: settings, current.mode) }
        if (status != null && status != ShizukuFirewallUserService.NO_WATCHDOG && status != STATUS_ERROR) {
            awaitingSince = 0L
            publish(
                when {
                    status == PrivateDnsWatchdog.STATUS_STRICT -> PrivateDnsState.Active(desired)
                    status == "auto:vpn" -> PrivateDnsState.PausedForVpn(desired)
                    status.startsWith("auto:") -> PrivateDnsState.Paused(desired)
                    else -> PrivateDnsState.Checking(desired)
                }
            )
            // The watchdog writes on its own: the setting observer brings the next state
            if (status == PrivateDnsWatchdog.STATUS_CHECKING || status == PrivateDnsWatchdog.STATUS_OFF) schedule(STATUS_REFRESH_MS)
            return
        }

        // No watchdog: strict mode must not stay set
        if (status == null && serviceComing(why)) {
            publish(PrivateDnsState.Checking(desired))
            schedule(SERVICE_WAIT_MS)
            return
        }
        awaitingSince = 0L
        if (current.mode == MODE_HOSTNAME) {
            Logger.warn("[PrivateDns] no watchdog (${status ?: "no user service"}): $desired on Automatic")
            if (!write(MODE_OPPORTUNISTIC, desired)) Logger.error("[PrivateDns] $desired could not be put on Automatic")
        }
        publish(PrivateDnsState.PausedForShizuku(desired))
    }

    /**
     * Whether the user service is about to connect: shortly after the process started (Shizuku's binder arrives a
     * moment later), or while the Shizuku firewall is binding it. Never for the periodic check or the boot, which
     * decide at once because the process may freeze right after.
     */
    private fun serviceComing(why: String): Boolean {
        if (why.contains(REASON_PERIODIC) || why.contains(REASON_BOOT)) return false
        val now = SystemClock.elapsedRealtime()
        if (now - attachedAt < SERVICE_WAIT_MS) return true
        val binding = shizuku.hasShizuku() && shizuku.state.value.let {
            it is ShizukuState.Applying || it is ShizukuState.Enforced || it is ShizukuState.Partial
        }
        if (!binding) return false
        if (awaitingSince == 0L) awaitingSince = now
        return now - awaitingSince < SERVICE_WAIT_MAX_MS
    }

    private fun watch(backend: FirewallBackend, host: String?, settings: AthenaSettings, writtenMode: String?): String = try {
        backend.watchPrivateDns(context.packageName, host, settings.privateDnsPreviousMode, settings.privateDnsPreviousHost, writtenMode)
            .also { if (host != null) Logger.debug { "[PrivateDns] watchdog $host: ${it.ifEmpty { "starting" }}" } }
    } catch (e: ShizukuBackendException) {
        Logger.warn("[PrivateDns] watchdog not reached: ${e.message}")
        STATUS_ERROR
    }

    /** Puts back the user's Private DNS from before Athena's first write. */
    private suspend fun restore(settings: AthenaSettings) {
        val mode = settings.privateDnsPreviousMode
        val host = settings.privateDnsPreviousHost
        Logger.debug { "[PrivateDns] restoring mode=$mode host=$host" }
        if (!writeRaw(KEY_SPECIFIER, host) || !writeRaw(KEY_MODE, mode)) {
            // Kept, so a later run restores it
            Logger.warn("[PrivateDns] could not restore Private DNS")
            schedule(SERVICE_WAIT_MS)
            return
        }
        save { it.copy(privateDnsApplied = null, privateDnsPreviousMode = null, privateDnsPreviousHost = null) }
    }

    private fun desiredHost(settings: AthenaSettings): String? {
        settings.privateDnsCustomHost.trim().lowercase().takeIf { it.isNotEmpty() }?.let { return it }
        return PrivateDnsPresets.forCategories(PrivateDnsPresets.parse(settings.privateDnsCategories))?.host
    }

    private fun isManaged(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
        context.getSystemService(UserManager::class.java)?.hasUserRestriction(UserManager.DISALLOW_CONFIG_PRIVATE_DNS) == true

    private fun hasPermission(): Boolean =
        context.checkSelfPermission(Manifest.permission.WRITE_SECURE_SETTINGS) == PackageManager.PERMISSION_GRANTED

    /** Lets Athena write Private DNS itself, once, through Shizuku; the grant stays across reboots and updates. */
    private fun ensurePermission(backend: FirewallBackend?): Boolean {
        if (hasPermission()) return true
        backend ?: return false
        try {
            val output = backend.executeCommand("pm grant ${context.packageName} ${Manifest.permission.WRITE_SECURE_SETTINGS}")
            Logger.debug { "[PrivateDns] pm grant: ${output.ifEmpty { "ok" }} granted=${hasPermission()}" }
        } catch (e: ShizukuBackendException) {
            Logger.warn("[PrivateDns] pm grant failed: ${e.message}")
        }
        return hasPermission()
    }

    private data class Current(val mode: String?, val host: String?) {
        override fun toString() = "$mode/$host"
    }

    private fun read(): Current {
        val resolver = context.contentResolver
        return Current(Settings.Global.getString(resolver, KEY_MODE), Settings.Global.getString(resolver, KEY_SPECIFIER))
    }

    // The hostname first: the mode makes Android use it
    private fun write(mode: String, host: String): Boolean = writeRaw(KEY_SPECIFIER, host) && writeRaw(KEY_MODE, mode)

    /** Writes one key with Athena's own permission, null removes the value. */
    private fun writeRaw(key: String, value: String?): Boolean {
        if (!hasPermission()) return false
        return try {
            Settings.Global.putString(context.contentResolver, key, value)
            true
        } catch (e: SecurityException) {
            Logger.warn("[PrivateDns] write $key refused: ${e.message}")
            false
        }
    }

    private fun setWatching(on: Boolean) {
        if (on == watching) return
        watching = on
        val resolver = context.contentResolver
        try {
            if (on) {
                resolver.registerContentObserver(Settings.Global.getUriFor(KEY_MODE), false, settingObserver)
                resolver.registerContentObserver(Settings.Global.getUriFor(KEY_SPECIFIER), false, settingObserver)
                connectivityManager.registerDefaultNetworkCallback(networkCallback, Handler(Looper.getMainLooper()))
            } else {
                resolver.unregisterContentObserver(settingObserver)
                connectivityManager.unregisterNetworkCallback(networkCallback)
                timer?.cancel()
                lastNetworkKey = null
                awaitingSince = 0L
            }
        } catch (e: Exception) {
            Logger.error("[PrivateDns] watching=$on failed: ${e.message}", e)
        }
    }

    // Main thread: the network only refreshes the shown state (the watchdog acts on it); capability changes are frequent
    private fun onNetwork() {
        val network = connectivityManager.activeNetwork
        val capabilities = network?.let { connectivityManager.getNetworkCapabilities(it) }
        val key = "$network ${capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)}"
        if (key == lastNetworkKey) return
        lastNetworkKey = key
        request("network")
    }

    private fun schedule(delayMs: Long) {
        timer?.cancel()
        timer = scope.launch {
            delay(delayMs)
            request("timer")
        }
    }

    private fun publish(state: PrivateDnsState) {
        if (_state.value != state) Logger.debug { "[PrivateDns] state ${_state.value} -> $state" }
        _state.value = state
    }

    private suspend fun load(): AthenaSettings? = preferencesUseCases.loadSettings.execute().fold(
        ifSuccess = { it },
        ifFailure = {
            Logger.error("[PrivateDns] settings not readable: ${it.message}")
            null
        }
    )

    private suspend fun save(transform: (AthenaSettings) -> AthenaSettings): Boolean =
        preferencesUseCases.updateSettings.execute(transform).fold(
            ifSuccess = { true },
            ifFailure = {
                Logger.error("[PrivateDns] settings not saved: ${it.message}")
                false
            }
        )

    companion object {
        const val KEY_MODE = PrivateDnsWatchdog.KEY_MODE
        const val KEY_SPECIFIER = PrivateDnsWatchdog.KEY_SPECIFIER
        const val MODE_HOSTNAME = PrivateDnsWatchdog.MODE_HOSTNAME
        const val MODE_OPPORTUNISTIC = PrivateDnsWatchdog.MODE_OPPORTUNISTIC
        const val REASON_PERIODIC = "periodic"
        const val REASON_BOOT = "boot"

        private const val STATUS_ERROR = "auto:error"
        private const val DEBOUNCE_MS = 300L
        // How long a just-started process waits for Shizuku's binder and the user service before going Automatic
        private const val SERVICE_WAIT_MS = 15_000L
        private const val SERVICE_WAIT_MAX_MS = 60_000L
        private const val STATUS_REFRESH_MS = 25_000L

        private val HOSTNAME = Regex("^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")

        /** Whether [host] can be a Private DNS hostname: a full DNS name, no scheme, port or path. */
        fun isValidHost(host: String): Boolean = HOSTNAME.matches(host.trim().lowercase())
    }
}
