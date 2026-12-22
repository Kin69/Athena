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
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.io.IOException
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** What Private DNS filtering in Shizuku mode is doing, for the Filtering screen. */
sealed class PrivateDnsState {
    /** Not in Shizuku mode, the firewall is off, or no hostname is chosen */
    data object Off : PrivateDnsState()
    /** Athena may not change Private DNS yet: Shizuku has to run once to allow it */
    data object NeedsShizuku : PrivateDnsState()
    /** A device policy (work or school) manages Private DNS */
    data object Managed : PrivateDnsState()
    /** The user's own Private DNS [host] is kept; null: Private DNS was changed in Android's settings */
    data class OwnInUse(val host: String?, val athenaHost: String) : PrivateDnsState()
    /** Set, Android has not confirmed it on this network yet */
    data class Checking(val host: String) : PrivateDnsState()
    data class Active(val host: String) : PrivateDnsState()
    /** The server could not be reached on this network: Private DNS is on Automatic until it can */
    data class Paused(val host: String) : PrivateDnsState()
}

/**
 * Filtering in Shizuku mode: Android's Private DNS (DNS over TLS, one hostname for the whole device) set to the
 * hostname the user entered or the preset of the Filtering switches, while the Shizuku firewall is on.
 *
 * Athena lets itself write the setting once, through Shizuku (pm grant WRITE_SECURE_SETTINGS), so it can restore and
 * repair it without Shizuku. The user's earlier mode and hostname are saved before the first write and put back when
 * filtering ends (firewall off, another mode), unless someone changed Private DNS since. A hostname the user set
 * themselves is not replaced without their tap. A server that does not validate on the current network would leave
 * the phone without DNS (strict mode has no fallback), so the setting goes to Automatic until a TLS check to the
 * server succeeds again, on the next network or after a delay. Every trigger asks for one run of a single worker.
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
    private var attached = false

    // Worker only
    private var watching = false
    private var notValidatedSince = 0L
    private var retryDelayMs = RETRY_FIRST_MS
    private var retryAt = 0L
    private var probedNetwork: Network? = null
    private var timer: Job? = null
    // What the user service was last told to put back after an uninstall, and which binding of it
    private var armed: List<String?>? = null
    private var armedOn: FirewallBackend? = null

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
        scope.launch(io) { worker() }
        scope.launch(io) {
            shizuku.awaitLoaded()
            // On and off, and the user service coming and going: the permission is granted through it
            shizuku.wanted.collect { request("shizuku") }
        }
        scope.launch(io) {
            shizuku.state.map { it is ShizukuState.Enforced || it is ShizukuState.Partial }.distinctUntilChanged().collect { request("shizuku-state") }
        }
    }

    /** Any thread. [reason] is for the debug log. */
    fun request(reason: String) {
        signal.trySend(reason)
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
            try {
                runOnce(reasons.joinToString(","))
                armUninstallRestore()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error("[PrivateDns] run why=$reasons failed: ${e.message}", e)
            }
        }
    }

    private suspend fun runOnce(why: String) {
        val settings = load() ?: return
        val filtering = settings.useShizukuMode == true && shizuku.wanted.value
        val desired = if (filtering) desiredHost(settings) else null
        val current = read()
        var applied = settings.privateDnsApplied
        var overridden = settings.privateDnsOverridden
        val force = replace.getAndSet(false)
        if (filterChanged.getAndSet(false) || force) overridden = false
        Logger.debug { "[PrivateDns] run why=$why filtering=$filtering desired=$desired applied=$applied fallback=${settings.privateDnsFallback} current=$current" }

        // Changed by the user or another app: theirs now, not restored and not fought over
        if (applied != null && !isAthenas(current, applied, settings.privateDnsFallback)) {
            Logger.warn("[PrivateDns] Private DNS was changed outside Athena: $current")
            save { it.copy(privateDnsApplied = null, privateDnsPreviousMode = null, privateDnsPreviousHost = null, privateDnsFallback = false, privateDnsOverridden = true) }
            applied = null
            overridden = !force
        }

        if (desired == null) {
            if (applied != null) restore(settings)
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
            if (!ensurePermission()) {
                publish(PrivateDnsState.NeedsShizuku)
                return
            }
            val network = connectivityManager.activeNetwork
            // A hostname that does not answer on this network would take DNS away at once
            val reachable = network == null || probe(desired, network)
            probedNetwork = network
            // Saved before writing, so a process death in between still restores the user's setting
            val saved = save {
                if (applied == null) {
                    it.copy(privateDnsApplied = desired, privateDnsPreviousMode = current.mode, privateDnsPreviousHost = current.host,
                        privateDnsFallback = !reachable, privateDnsOverridden = false)
                } else {
                    it.copy(privateDnsApplied = desired, privateDnsFallback = !reachable, privateDnsOverridden = false)
                }
            }
            if (!saved) return
            if (!write(if (reachable) MODE_HOSTNAME else MODE_OPPORTUNISTIC, desired)) {
                Logger.warn("[PrivateDns] $desired not written")
                publish(PrivateDnsState.NeedsShizuku)
                return
            }
            Logger.debug { "[PrivateDns] set $desired reachable=$reachable (was $current)" }
            notValidatedSince = 0L
            retryDelayMs = RETRY_FIRST_MS
            if (reachable) {
                publish(PrivateDnsState.Checking(desired))
                schedule(GRACE_MS)
            } else {
                publish(PrivateDnsState.Paused(desired))
                scheduleRetry()
            }
            return
        }
        watch(desired, settings.privateDnsFallback, why)
    }

    /** Athena's hostname is set: falls back to Automatic when it stops working, and back to it when it works again. */
    private suspend fun watch(host: String, fallback: Boolean, why: String) {
        val network = connectivityManager.activeNetwork
        if (!fallback) {
            val capabilities = network?.let { connectivityManager.getNetworkCapabilities(it) }
            if (network == null || capabilities == null) {
                notValidatedSince = 0L
                publish(PrivateDnsState.Checking(host))
                return
            }
            if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                notValidatedSince = 0L
                retryDelayMs = RETRY_FIRST_MS
                publish(PrivateDnsState.Active(host))
                return
            }
            // Android signs in to a portal without Private DNS; until then no DNS works anyway
            if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) {
                notValidatedSince = 0L
                publish(PrivateDnsState.Checking(host))
                return
            }
            val now = SystemClock.elapsedRealtime()
            if (notValidatedSince == 0L) notValidatedSince = now
            val waited = now - notValidatedSince
            if (waited < GRACE_MS) {
                publish(PrivateDnsState.Checking(host))
                schedule(GRACE_MS - waited)
                return
            }
            val properties = connectivityManager.getLinkProperties(network)
            Logger.warn("[PrivateDns] $host not validated for ${waited / 1000} s (active=${properties?.isPrivateDnsActive} server=${properties?.privateDnsServerName}), Automatic until it answers")
            if (!save { it.copy(privateDnsFallback = true) }) return
            write(MODE_OPPORTUNISTIC, host)
            notValidatedSince = 0L
            probedNetwork = network
            publish(PrivateDnsState.Paused(host))
            scheduleRetry()
            return
        }
        publish(PrivateDnsState.Paused(host))
        if (network == null) return
        val now = SystemClock.elapsedRealtime()
        val due = network != probedNetwork || now >= retryAt || why.contains(REASON_PERIODIC) || why.contains("filter")
        if (!due) return
        probedNetwork = network
        if (probe(host, network)) {
            Logger.debug { "[PrivateDns] $host answers again, leaving Automatic" }
            if (!save { it.copy(privateDnsFallback = false) }) return
            write(MODE_HOSTNAME, host)
            notValidatedSince = 0L
            publish(PrivateDnsState.Checking(host))
            schedule(GRACE_MS)
        } else {
            scheduleRetry()
        }
    }

    /**
     * Android tells no app that it is being uninstalled, but Shizuku destroys Athena's user service when its APK is gone:
     * the user service then puts back the user's Private DNS, while it runs (until a reboot or Shizuku stops).
     */
    private suspend fun armUninstallRestore() {
        val backend = shizuku.userService() ?: return
        val settings = load() ?: return
        val values = listOf(settings.privateDnsApplied, settings.privateDnsPreviousMode, settings.privateDnsPreviousHost)
        if (backend === armedOn && values == armed) return
        try {
            backend.setPrivateDnsRestore(context.packageName, values[0], values[1], values[2])
            armed = values
            armedOn = backend
            Logger.debug { "[PrivateDns] uninstall restore armed host=${values[0]} previous=${values[1]}/${values[2]}" }
        } catch (e: ShizukuBackendException) {
            Logger.warn("[PrivateDns] uninstall restore not armed: ${e.message}")
        }
    }

    /** Puts back the user's Private DNS from before Athena's first write. */
    private suspend fun restore(settings: AthenaSettings) {
        val mode = settings.privateDnsPreviousMode
        val host = settings.privateDnsPreviousHost
        Logger.debug { "[PrivateDns] restoring mode=$mode host=$host" }
        if (!writeRaw(KEY_SPECIFIER, host) || !writeRaw(KEY_MODE, mode)) {
            // Kept, so a later run (Shizuku back) restores it
            Logger.warn("[PrivateDns] could not restore Private DNS")
            return
        }
        save { it.copy(privateDnsApplied = null, privateDnsPreviousMode = null, privateDnsPreviousHost = null, privateDnsFallback = false) }
    }

    private fun desiredHost(settings: AthenaSettings): String? {
        settings.privateDnsCustomHost.trim().lowercase().takeIf { it.isNotEmpty() }?.let { return it }
        return PrivateDnsPresets.forCategories(PrivateDnsPresets.parse(settings.privateDnsCategories))?.host
    }

    /** Athena's hostname, in strict mode or in the fallback to Automatic */
    private fun isAthenas(current: Current, applied: String, fallback: Boolean): Boolean =
        current.host == applied && (current.mode == MODE_HOSTNAME || (fallback && current.mode == MODE_OPPORTUNISTIC))

    private fun isManaged(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
        context.getSystemService(UserManager::class.java)?.hasUserRestriction(UserManager.DISALLOW_CONFIG_PRIVATE_DNS) == true

    private fun hasPermission(): Boolean =
        context.checkSelfPermission(Manifest.permission.WRITE_SECURE_SETTINGS) == PackageManager.PERMISSION_GRANTED

    /** Lets Athena write Private DNS itself, once, through Shizuku; the grant stays across reboots and updates. */
    private fun ensurePermission(): Boolean {
        if (hasPermission()) return true
        val backend = shizuku.userService() ?: return false
        try {
            val output = backend.executeCommand("pm grant ${context.packageName} ${Manifest.permission.WRITE_SECURE_SETTINGS}")
            Logger.debug { "[PrivateDns] pm grant: ${output.ifEmpty { "ok" }} granted=${hasPermission()}" }
        } catch (e: ShizukuBackendException) {
            Logger.warn("[PrivateDns] pm grant failed: ${e.message}")
        }
        // Without the grant the writes go through the user service while it runs
        return hasPermission() || shizuku.userService() != null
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

    /** Writes one key, null removes the value; false if neither Athena nor the user service could. */
    private fun writeRaw(key: String, value: String?): Boolean {
        if (hasPermission()) {
            try {
                Settings.Global.putString(context.contentResolver, key, value)
                return true
            } catch (e: SecurityException) {
                Logger.warn("[PrivateDns] write $key refused: ${e.message}")
            }
        }
        val backend = shizuku.userService() ?: return false
        return try {
            backend.executeCommand(if (value == null) "settings delete global $key" else "settings put global $key $value")
            Settings.Global.getString(context.contentResolver, key) == value
        } catch (e: ShizukuBackendException) {
            Logger.warn("[PrivateDns] write $key through Shizuku failed: ${e.message}")
            false
        }
    }

    /**
     * Whether [host] answers DNS over TLS on [network] the way Android checks it: port 853, a certificate from a
     * system CA for that name. Needs working DNS, so it runs only while Private DNS is not strict.
     */
    private fun probe(host: String, network: Network): Boolean {
        val addresses = try {
            network.getAllByName(host).take(PROBE_ADDRESSES)
        } catch (e: IOException) {
            Logger.debug { "[PrivateDns] probe $host: not resolved (${e.message})" }
            return false
        }
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        for (address in addresses) {
            try {
                network.socketFactory.createSocket().use { raw ->
                    raw.connect(InetSocketAddress(address, DOT_PORT), PROBE_TIMEOUT_MS)
                    raw.soTimeout = PROBE_TIMEOUT_MS
                    (factory.createSocket(raw, host, DOT_PORT, true) as SSLSocket).use { tls ->
                        tls.startHandshake()
                        if (HttpsURLConnection.getDefaultHostnameVerifier().verify(host, tls.session)) {
                            Logger.debug { "[PrivateDns] probe $host ${address.hostAddress}: ok" }
                            return true
                        }
                        Logger.debug { "[PrivateDns] probe $host ${address.hostAddress}: certificate not for $host" }
                    }
                }
            } catch (e: IOException) {
                Logger.debug { "[PrivateDns] probe $host ${address.hostAddress}: ${e.message}" }
            }
        }
        return false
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
                notValidatedSince = 0L
                probedNetwork = null
                retryDelayMs = RETRY_FIRST_MS
            }
        } catch (e: Exception) {
            Logger.error("[PrivateDns] watching=$on failed: ${e.message}", e)
        }
    }

    // Main thread. Capability changes come often (signal strength): only the parts that matter wake the worker
    private fun onNetwork() {
        val network = connectivityManager.activeNetwork
        val capabilities = network?.let { connectivityManager.getNetworkCapabilities(it) }
        val properties = network?.let { connectivityManager.getLinkProperties(it) }
        val key = "$network ${capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)} " +
            "${capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)} " +
            "${properties?.isPrivateDnsActive} ${properties?.privateDnsServerName}"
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

    private fun scheduleRetry() {
        retryAt = SystemClock.elapsedRealtime() + retryDelayMs
        schedule(retryDelayMs)
        retryDelayMs = (retryDelayMs * 2).coerceAtMost(RETRY_MAX_MS)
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
        const val KEY_MODE = "private_dns_mode"
        const val KEY_SPECIFIER = "private_dns_specifier"
        const val MODE_HOSTNAME = "hostname"
        const val MODE_OPPORTUNISTIC = "opportunistic"
        const val REASON_PERIODIC = "periodic"

        private const val DOT_PORT = 853
        private const val DEBOUNCE_MS = 300L
        // Strict lookups fail after 4-17 s and the network then loses VALIDATED; one probe round later it is broken
        private const val GRACE_MS = 20_000L
        private const val RETRY_FIRST_MS = 5 * 60_000L
        private const val RETRY_MAX_MS = 60 * 60_000L
        private const val PROBE_TIMEOUT_MS = 5_000
        private const val PROBE_ADDRESSES = 2

        private val HOSTNAME = Regex("^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")

        /** Whether [host] can be a Private DNS hostname: a full DNS name, no scheme, port or path. */
        fun isValidHost(host: String): Boolean = HOSTNAME.matches(host.trim().lowercase())
    }
}
