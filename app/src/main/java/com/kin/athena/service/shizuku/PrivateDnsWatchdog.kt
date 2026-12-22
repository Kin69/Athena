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

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import java.io.IOException
import java.net.InetSocketAddress
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Runs in the Shizuku user service (shell, outside Athena's app process: never frozen or killed with it) and is the
 * only writer of strict Private DNS. Strict mode has no fallback: a server that does not answer, or any VPN on the
 * device (strict + VPN breaks every lookup), takes all DNS away. So it goes strict only after a DNS-over-TLS check of
 * the server from this device, only while no VPN network exists, and back to Automatic (opportunistic, the hostname
 * kept) when the default network loses validation or a VPN connects. Athena writes Automatic itself whenever this
 * watchdog cannot run. Also puts the user's Private DNS back when Athena's package is gone.
 */
class PrivateDnsWatchdog(context: Context, private val shell: (List<String>) -> String?) {

    private val shellContext = NetworkSplit.ShellContext(context)
    private val packageManager: PackageManager? = try { context.packageManager } catch (e: Exception) { null }
    private val thread = HandlerThread("PrivateDnsWatchdog").apply { start() }
    private val handler = Handler(thread.looper)

    // Handler thread only
    private var manager: ConnectivityManager? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private val networks = HashMap<Network, NetworkCapabilities?>()
    // Written on the handler thread, read by destroy() on a binder thread
    @Volatile
    private var armed: Armed? = null
    private var written: String? = null
    private var notValidatedSince = 0L
    private var failedNetwork: Network? = null
    private var retryDelayMs = RETRY_FIRST_MS
    private var retryAt = 0L
    private var packageMisses = 0
    private var selfCheckPending = false

    @Volatile
    private var status = STATUS_OFF
        set(value) {
            if (field != value) Logger.debug { "[PrivateDns] watchdog status ${field.ifEmpty { "off" }} -> ${value.ifEmpty { "off" }}" }
            field = value
        }

    private data class Armed(val packageName: String, val host: String, val previousMode: String?, val previousHost: String?)

    private val check = Runnable { guard { evaluate() } }
    private val packageCheck = Runnable { guard { checkPackage() } }
    private val selfCheck = Runnable { guard { selfCheckPending = false; checkDns() } }

    /**
     * Athena's hostname (null: nothing to watch), the user's Private DNS from before (for an uninstall) and the mode
     * Athena last wrote. Returns the status: [STATUS_OFF], [STATUS_STRICT], [STATUS_CHECKING], "auto:<why>" or
     * [STATUS_CHANGED] (someone else changed Private DNS: no more writes).
     */
    fun watch(packageName: String, host: String?, previousMode: String?, previousHost: String?, writtenMode: String?): String {
        val next = host?.let { Armed(packageName, it, previousMode, previousHost) }
        handler.post {
            guard {
                if (next == armed) return@guard
                val sameHost = next != null && next.host == armed?.host
                armed = next
                if (next == null) {
                    stop()
                    return@guard
                }
                if (!sameHost) {
                    written = writtenMode
                    failedNetwork = null
                    retryDelayMs = RETRY_FIRST_MS
                    retryAt = 0L
                    notValidatedSince = 0L
                    status = STATUS_CHECKING
                }
                start()
                // After the callback has reported the networks that exist now
                later()
            }
        }
        return status
    }

    private fun start() {
        if (callback != null) return
        try {
            val binder = Class.forName("android.os.ServiceManager").getMethod("getService", String::class.java)
                .invoke(null, "connectivity") as? IBinder ?: throw IllegalStateException("No connectivity service")
            val service = Class.forName("android.net.IConnectivityManager\$Stub").getMethod("asInterface", IBinder::class.java)
                .invoke(null, binder) ?: throw IllegalStateException("No connectivity service")
            val constructor = ConnectivityManager::class.java.declaredConstructors.first {
                it.parameterTypes.size == 2 && it.parameterTypes[0] == Context::class.java
            }
            constructor.isAccessible = true
            val cm = constructor.newInstance(shellContext, service) as ConnectivityManager
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = guard {
                    networks[network] = try { manager?.getNetworkCapabilities(network) } catch (e: Exception) { null }
                    later()
                }
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = guard {
                    val before = networks.put(network, caps)
                    if (before?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ||
                        before?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) later()
                }
                override fun onLost(network: Network) = guard {
                    networks.remove(network)
                    later()
                }
            }
            manager = cm
            callback = cb
            // Every network, VPNs of any app included
            cm.registerNetworkCallback(NetworkRequest.Builder().removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), cb, handler)
            handler.postDelayed(packageCheck, PACKAGE_CHECK_MS)
        } catch (e: Throwable) {
            Logger.error("[PrivateDns] watchdog cannot watch networks: $e")
            manager = null
            callback = null
            // Nothing watches: Automatic
            armed?.let { if (read().first == MODE_HOSTNAME) put(MODE_OPPORTUNISTIC) }
            status = "auto:error"
        }
    }

    private fun stop() {
        try { callback?.let { manager?.unregisterNetworkCallback(it) } } catch (e: Throwable) { }
        callback = null
        manager = null
        networks.clear()
        handler.removeCallbacks(check)
        handler.removeCallbacks(packageCheck)
        handler.removeCallbacks(selfCheck)
        selfCheckPending = false
        packageMisses = 0
        status = STATUS_OFF
    }

    private fun later() {
        handler.removeCallbacks(check)
        handler.postDelayed(check, DEBOUNCE_MS)
    }

    private fun evaluate() {
        val now = armed ?: return
        if (status == STATUS_CHANGED) return
        val (mode, specifier) = read()
        if (specifier != now.host || (mode != MODE_HOSTNAME && mode != MODE_OPPORTUNISTIC) || (written != null && mode != written)) {
            Logger.warn("[PrivateDns] watchdog: changed outside Athena to $mode/$specifier, hands off")
            status = STATUS_CHANGED
            return
        }
        val vpn = vpnConnected()
        val network = manager?.activeNetwork
        val caps = network?.let { networks[it] ?: manager?.getNetworkCapabilities(it) }
        if (vpn) {
            if (mode == MODE_HOSTNAME) automatic("a VPN connected")
            status = "auto:vpn"
            return
        }
        if (mode == MODE_HOSTNAME) {
            when {
                caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true -> {
                    notValidatedSince = 0L
                    retryDelayMs = RETRY_FIRST_MS
                    status = STATUS_STRICT
                    if (!selfCheckPending) {
                        selfCheckPending = true
                        handler.postDelayed(selfCheck, SELF_CHECK_MS)
                    }
                }
                // No network, or a portal Android signs in to without Private DNS: nothing works anyway
                network == null || caps == null || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) -> {
                    notValidatedSince = 0L
                    status = STATUS_CHECKING
                }
                else -> {
                    val t = SystemClock.elapsedRealtime()
                    if (notValidatedSince == 0L) notValidatedSince = t
                    if (t - notValidatedSince < GRACE_MS) {
                        status = STATUS_CHECKING
                        handler.postDelayed(check, GRACE_MS - (t - notValidatedSince))
                    } else {
                        automatic("not validated for ${(t - notValidatedSince) / 1000} s")
                        failedNetwork = network
                        status = "auto:unreachable"
                        scheduleRetry()
                    }
                }
            }
            return
        }
        // Automatic: strict again only on a network where the server answers, once per network or after the delay
        if (network == null || caps == null) {
            if (status == STATUS_CHECKING) status = "auto:offline"
            return
        }
        val wait = retryAt - SystemClock.elapsedRealtime()
        if (network == failedNetwork && wait > 0) {
            handler.removeCallbacks(check)
            handler.postDelayed(check, wait)
            return
        }
        if (probe(now.host, network)) {
            put(MODE_HOSTNAME)
            notValidatedSince = 0L
            status = STATUS_CHECKING
            handler.postDelayed(check, GRACE_MS)
        } else {
            failedNetwork = network
            status = "auto:unreachable"
            scheduleRetry()
        }
    }

    /**
     * Android validates a network when it connects, and again only after a data stall it detects, so a server that
     * stops answering on a network already validated (an outage, DoT blocked later) can leave every lookup failing for
     * a long time. While strict, one lookup of the name Android's own check uses, every [SELF_CHECK_MS] while the device
     * is awake; two failures 5 s apart mean Automatic.
     */
    private fun checkDns() {
        val now = armed ?: return
        if (status != STATUS_STRICT) return
        val network = manager?.activeNetwork
        if (network != null && !resolves(network)) {
            SystemClock.sleep(5_000)
            if (armed == now && status == STATUS_STRICT && !resolves(network)) {
                automatic("lookups through ${now.host} fail")
                failedNetwork = network
                status = "auto:unreachable"
                scheduleRetry()
                return
            }
        }
        selfCheckPending = true
        handler.postDelayed(selfCheck, SELF_CHECK_MS)
    }

    // Bounded: with DoT packets dropped, a strict lookup can block for minutes (the resolver's DoT connect timeout)
    private fun resolves(network: Network): Boolean {
        val name = "${java.util.UUID.randomUUID().toString().take(8)}-dnsotls-ds.metric.gstatic.com"
        val lookup = FutureTask { network.getAllByName(name).isNotEmpty() }
        Thread(lookup, "PrivateDnsSelfCheck").apply { isDaemon = true }.start()
        return try {
            lookup.get(LOOKUP_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            Logger.debug { "[PrivateDns] watchdog self-check failed: ${e.cause?.message ?: e}" }
            lookup.cancel(true)
            false
        }
    }

    // The callback's view, and every network asked now: a VPN must never be missed before going strict
    private fun vpnConnected(): Boolean {
        if (networks.values.any { it?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }) return true
        val cm = manager ?: return true
        return try {
            @Suppress("DEPRECATION")
            cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        } catch (e: Exception) {
            true
        }
    }

    private fun automatic(why: String) {
        Logger.warn("[PrivateDns] watchdog: Automatic, $why")
        put(MODE_OPPORTUNISTIC)
        notValidatedSince = 0L
    }

    private fun scheduleRetry() {
        retryAt = SystemClock.elapsedRealtime() + retryDelayMs
        handler.removeCallbacks(check)
        handler.postDelayed(check, retryDelayMs)
        retryDelayMs = (retryDelayMs * 2).coerceAtMost(RETRY_MAX_MS)
    }

    /** Athena gone (uninstall): the user's Private DNS back, if it is still Athena's, then the user service exits. */
    private fun checkPackage() {
        val now = armed ?: return
        packageMisses = if (isInstalled(now.packageName)) 0 else packageMisses + 1
        if (packageMisses < 2) {
            handler.postDelayed(packageCheck, PACKAGE_CHECK_MS)
            return
        }
        restoreIfRemoved()
        Logger.warn("[PrivateDns] ${now.packageName} is gone, user service exits")
        System.exit(0)
    }

    /** From the user service's destroy() and the package check: only when Athena's package is really gone. */
    fun restoreIfRemoved() {
        val now = armed ?: return
        if (isInstalled(now.packageName)) return
        val (_, specifier) = read()
        if (specifier != now.host) return
        set(KEY_SPECIFIER, now.previousHost)
        set(KEY_MODE, now.previousMode)
        Logger.warn("[PrivateDns] ${now.packageName} was uninstalled: Private DNS put back to ${now.previousMode}/${now.previousHost}")
    }

    private fun isInstalled(packageName: String): Boolean {
        packageManager?.let {
            try {
                it.getPackageInfo(packageName, 0)
                return true
            } catch (e: PackageManager.NameNotFoundException) {
                return false
            } catch (e: Exception) {
                // Asked pm below
            }
        }
        return shell(listOf("pm", "path", packageName))?.contains("package:") != false
    }

    private fun read(): Pair<String?, String?> =
        get(KEY_MODE) to get(KEY_SPECIFIER)

    private fun get(key: String): String? =
        shell(listOf("settings", "get", "global", key))?.trim()?.takeIf { it.isNotEmpty() && it != "null" }

    private fun put(mode: String) {
        set(KEY_MODE, mode)
        written = mode
    }

    private fun set(key: String, value: String?) {
        shell(if (value == null) listOf("settings", "delete", "global", key) else listOf("settings", "put", "global", key, value))
    }

    /** DNS over TLS the way Android checks it: port 853, a certificate from a system CA for [host]. Runs as shell. */
    private fun probe(host: String, network: Network): Boolean {
        val addresses = try {
            network.getAllByName(host).take(PROBE_ADDRESSES)
        } catch (e: IOException) {
            Logger.debug { "[PrivateDns] watchdog probe $host: not resolved (${e.message})" }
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
                        if (HttpsURLConnection.getDefaultHostnameVerifier().verify(host, tls.session)) return true
                    }
                }
            } catch (e: IOException) {
                Logger.debug { "[PrivateDns] watchdog probe $host ${address.hostAddress}: ${e.message}" }
            }
        }
        return false
    }

    private inline fun guard(block: () -> Unit) {
        try {
            block()
        } catch (e: Throwable) {
            Logger.error("[PrivateDns] watchdog: ${e.message}", e)
        }
    }

    companion object {
        const val STATUS_OFF = ""
        const val STATUS_STRICT = "strict"
        const val STATUS_CHECKING = "checking"
        const val STATUS_CHANGED = "changed"
        const val KEY_MODE = "private_dns_mode"
        const val KEY_SPECIFIER = "private_dns_specifier"
        const val MODE_HOSTNAME = "hostname"
        const val MODE_OPPORTUNISTIC = "opportunistic"

        private const val DOT_PORT = 853
        private const val DEBOUNCE_MS = 500L
        // Strict lookups fail after 4-17 s and the network then loses VALIDATED
        private const val GRACE_MS = 20_000L
        private const val RETRY_FIRST_MS = 5 * 60_000L
        private const val RETRY_MAX_MS = 60 * 60_000L
        private const val PROBE_TIMEOUT_MS = 5_000
        private const val PROBE_ADDRESSES = 2
        private const val PACKAGE_CHECK_MS = 30_000L
        private const val SELF_CHECK_MS = 5 * 60_000L
        // A strict lookup fails after 4.2-16.8 s when the server is unreachable, and answers in milliseconds otherwise
        private const val LOOKUP_TIMEOUT_MS = 20_000L
    }
}
