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

import android.app.ActivityManager
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Proxy
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit

/**
 * Blocks apps on Wi-Fi only, from the Shizuku user service. Their uids go on a deny chain as soon as any non-mobile
 * network connects (before it validates or becomes the default network), and come off 3 s after only validated mobile
 * data is left. Uses chain 8 (OEM_DENY_2) when nobody else does, else per-uid rules on chain 9.
 */
class NetworkSplit(
    context: Context,
    private val setRule: (chain: Int, uid: Int, deny: Boolean) -> Boolean,
    private val setChainEnabled: (chain: Int, enabled: Boolean) -> Boolean
) {
    private val shell = ShellContext(context)
    private val thread = HandlerThread("NetworkSplit").apply { start() }
    private val handler = Handler(thread.looper)

    // Only used on the handler thread
    private var chain = 0
    private var binder: IBinder? = null
    private var manager: ConnectivityManager? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var activityManager: ActivityManager? = null
    private var freezeListener: Any? = null
    private var stopped = false
    private var failed = false
    private val networks = HashMap<Network, NetworkCapabilities?>()
    private var blocked = emptySet<Int>()
    private val denied = HashSet<Int>()
    private var allowSince = 0L
    private var holdMs = HOLD_MS
    private var lastFlip = 0L
    private val flips = ArrayDeque<Long>()

    @Volatile
    private var state = IDLE

    private val recheck = Runnable { guard { evaluate() } }
    private val reconnect = Runnable { guard { watch(); evaluate() } }
    private val death = IBinder.DeathRecipient { handler.post { guard { lost() } } }

    init {
        handler.post {
            guard {
                chain = pickChain()
                watch()
                watchFreezes()
                evaluate()
            }
        }
    }

    fun update(wifiBlocked: IntArray) {
        val uids = wifiBlocked.filter { FirewallChain.appIdOf(it) >= FirewallChain.FIRST_APPLICATION_UID }.toSet()
        val done = CountDownLatch(1)
        val posted = handler.post {
            guard {
                if (stopped) return@guard
                blocked = uids
                release(denied - uids)
                evaluate()
            }
            done.countDown()
        }
        // The user service writes chain 9 right after: an app leaving the split must be released here first
        if (posted && Looper.myLooper() != thread.looper) done.await(5, TimeUnit.SECONDS)
    }

    fun stop() {
        val done = CountDownLatch(1)
        val posted = handler.post {
            guard {
                if (!stopped) {
                    stopped = true
                    handler.removeCallbacks(recheck)
                    handler.removeCallbacks(reconnect)
                    unwatch()
                    unwatchFreezes()
                    release(denied.toSet())
                    if (chain == OEM_DENY_2) {
                        setChainEnabled(OEM_DENY_2, false)
                        if (denied.isEmpty()) setProperty(OWNER_PROP, "0")
                    }
                    if (denied.isNotEmpty()) Logger.warn("NetworkSplit: ${denied.size} uids left on chain $chain")
                    blocked = emptySet()
                }
            }
            state = IDLE
            done.countDown()
        }
        if (posted && Looper.myLooper() != thread.looper) done.await(5, TimeUnit.SECONDS)
        thread.quitSafely()
    }

    fun describe(): String = state

    private fun evaluate() {
        if (stopped || chain == 0) return
        if (exposed()) {
            handler.removeCallbacks(recheck)
            allowSince = 0
            val missing = blocked - denied
            if (missing.isNotEmpty()) deny(missing)
        } else if (denied.isNotEmpty()) {
            val now = SystemClock.uptimeMillis()
            if (allowSince == 0L) {
                allowSince = now
                if (now - lastFlip > CALM_MS) {
                    holdMs = HOLD_MS
                    flips.clear()
                }
            }
            if (now >= allowSince + holdMs) {
                release(denied.toSet())
            } else {
                handler.removeCallbacks(recheck)
                handler.postAtTime(recheck, allowSince + holdMs)
            }
        }
        publish()
    }

    // Wi-Fi, Ethernet, a VPN without mobile underneath, anything not mobile, or not knowing: the apps may reach Wi-Fi
    private fun exposed(): Boolean {
        if (callback == null) return true
        var mobile = false
        for (caps in networks.values) {
            if (caps == null) return true
            val cellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) || caps.hasTransport(TRANSPORT_SATELLITE)
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || !cellular) return true
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) mobile = true
        }
        return !mobile
    }

    private fun deny(uids: Set<Int>) {
        val now = SystemClock.uptimeMillis()
        if (denied.isEmpty()) {
            lastFlip = now
            flips.addLast(now)
            while (flips.first() < now - FLAP_WINDOW_MS) flips.removeFirst()
            if (flips.size > FLAPS) holdMs = (holdMs * 2).coerceAtMost(MAX_HOLD_MS)
        }
        var ok = true
        for (uid in uids) if (setRule(chain, uid, true)) denied += uid else ok = false
        // Turning the chain on again resets the open TCP connections of every uid on it (Android 14+)
        ok = setChainEnabled(chain, true) && ok
        failed = !ok
        if (!ok) handler.postDelayed(recheck, RETRY_MS)
        Logger.info("NetworkSplit: denied ${uids.size} uids on chain $chain, ok=$ok hold=${holdMs}ms")
    }

    private fun release(uids: Set<Int>) {
        if (uids.isEmpty()) return
        var ok = true
        for (uid in uids) if (setRule(chain, uid, false)) denied -= uid else ok = false
        failed = !ok
        if (denied.isEmpty()) {
            allowSince = 0
            lastFlip = SystemClock.uptimeMillis()
        }
        if (!ok) handler.postDelayed(recheck, RETRY_MS)
        Logger.info("NetworkSplit: allowed ${uids.size} uids on chain $chain, ok=$ok")
    }

    private fun publish() {
        state = when {
            stopped || blocked.isEmpty() -> IDLE
            failed || callback == null -> FAILED
            denied.isNotEmpty() -> BLOCKING
            else -> ALLOWING
        }
    }

    /**
     * Chain 8 if it is off and empty, or if an earlier copy of this service took it (the property lives until a
     * reboot, like the chain). Its leftover uids are then ours to release. Else chain 9, never replaced as a whole.
     */
    private fun pickChain(): Int {
        val dump = ShizukuFirewallUserService.run(listOf("dumpsys", "connectivity", "trafficcontroller"))
            ?.takeIf { it.second == 0 }?.first
        val onChain = dump?.lineSequence()?.mapNotNull { ON_CHAIN.find(it)?.groupValues?.get(1)?.toIntOrNull() }?.toSet()
        if (getProperty(OWNER_PROP) == OEM_DENY_2.toString()) {
            onChain?.let { denied += it }
            Logger.info("NetworkSplit: chain 8 again, ${denied.size} uids on it")
            return OEM_DENY_2
        }
        val enabled = try {
            val service = connectivity().second
            service.javaClass.getMethod("getFirewallChainEnabled", Int::class.javaPrimitiveType)
                .invoke(service, OEM_DENY_2) as Boolean
        } catch (e: Throwable) {
            dump?.lineSequence()?.firstOrNull { it.contains("ownerMatch configuration") }?.contains("OEM_DENY_2_MATCH")
        }
        if (onChain != null && onChain.isEmpty() && enabled == false && setProperty(OWNER_PROP, OEM_DENY_2.toString())) {
            Logger.info("NetworkSplit: using chain 8")
            return OEM_DENY_2
        }
        Logger.info("NetworkSplit: chain 8 in use (enabled=$enabled uids=${onChain?.size}), using chain 9")
        return FirewallChain.OEM_DENY_3
    }

    private fun watch() {
        if (callback != null || stopped) return
        var linked: IBinder? = null
        try {
            val (b, service) = connectivity()
            val constructor = ConnectivityManager::class.java.declaredConstructors.first {
                it.parameterTypes.size == 2 && it.parameterTypes[0] == Context::class.java
            }
            constructor.isAccessible = true
            val cm = constructor.newInstance(shell, service) as ConnectivityManager
            b.linkToDeath(death, 0)
            linked = b
            networks.clear()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = guard {
                    if (callback !== this) return@guard
                    // Deny before the Wi-Fi validates: ask for its capabilities now instead of waiting for them
                    networks[network] = try { manager?.getNetworkCapabilities(network) } catch (e: Exception) { null }
                    evaluate()
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = guard {
                    if (callback !== this) return@guard
                    networks[network] = caps
                    evaluate()
                }

                override fun onLost(network: Network) = guard {
                    if (callback !== this) return@guard
                    networks.remove(network)
                    evaluate()
                }
            }
            binder = b
            manager = cm
            callback = cb
            // Every network, VPNs and background mobile data included
            val request = NetworkRequest.Builder().removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
            cm.registerNetworkCallback(request, cb, handler)
            Logger.info("NetworkSplit: watching networks as ${shell.packageName}")
        } catch (e: Throwable) {
            Logger.error("NetworkSplit: cannot watch networks: $e")
            try { linked?.unlinkToDeath(death, 0) } catch (ignored: Throwable) { }
            callback = null
            binder = null
            manager = null
            handler.postDelayed(reconnect, RETRY_MS)
        }
    }

    private fun unwatch() {
        try { callback?.let { manager?.unregisterNetworkCallback(it) } } catch (e: Throwable) { }
        try { binder?.unlinkToDeath(death, 0) } catch (e: Throwable) { }
        callback = null
        manager = null
        binder = null
        networks.clear()
    }

    // system_server restarted: its rules and our callback are gone
    private fun lost() {
        Logger.warn("NetworkSplit: connectivity service died")
        callback = null
        manager = null
        binder = null
        networks.clear()
        denied.clear()
        evaluate()
        handler.postDelayed(reconnect, RETRY_MS)
    }

    /**
     * Android 16 holds back the callbacks of every request a uid made before it froze, and the shell app shares our
     * uid. When it freezes, deny until a new request (not held back) reports the networks again.
     */
    private fun watchFreezes() {
        if (Build.VERSION.SDK_INT < 34) return
        try {
            val am = ActivityManager::class.java.getDeclaredConstructor(Context::class.java, Handler::class.java)
                .apply { isAccessible = true }.newInstance(shell, handler)
            val type = Class.forName("android.app.ActivityManager\$UidFrozenStateChangedCallback")
            val listener = Proxy.newProxyInstance(type.classLoader, arrayOf(type), InvocationHandler { proxy, method, args ->
                when (method.name) {
                    "onUidFrozenStateChanged" -> {
                        val uids = args[0] as IntArray
                        val states = args[1] as IntArray
                        if (uids.indices.any { uids[it] == Process.myUid() && states[it] == UID_FROZEN }) {
                            handler.post { guard { frozen() } }
                        }
                        null
                    }
                    "equals" -> proxy === args?.get(0)
                    "hashCode" -> System.identityHashCode(proxy)
                    else -> "NetworkSplit"
                }
            })
            ActivityManager::class.java.getMethod("registerUidFrozenStateChangedCallback", Executor::class.java, type)
                .invoke(am, Executor { it.run() }, listener)
            activityManager = am
            freezeListener = listener
        } catch (e: Throwable) {
            Logger.warn("NetworkSplit: uid freezes not watched: $e")
        }
    }

    private fun unwatchFreezes() {
        val listener = freezeListener ?: return
        try {
            ActivityManager::class.java.methods.first { it.name == "unregisterUidFrozenStateChangedCallback" }
                .invoke(activityManager, listener)
        } catch (e: Throwable) { }
        freezeListener = null
    }

    private fun frozen() {
        if (callback == null || stopped) return
        Logger.warn("NetworkSplit: uid ${Process.myUid()} frozen, watching networks again")
        unwatch()
        evaluate()
        handler.removeCallbacks(reconnect)
        handler.postDelayed(reconnect, FROZEN_MS)
    }

    private inline fun guard(block: () -> Unit) {
        try {
            block()
        } catch (e: Throwable) {
            Logger.error("NetworkSplit: ${e.message}", e)
            failed = true
            publish()
        }
    }

    private fun connectivity(): Pair<IBinder, Any> {
        val b = Class.forName("android.os.ServiceManager").getMethod("getService", String::class.java)
            .invoke(null, "connectivity") as? IBinder ?: throw IllegalStateException("No connectivity service")
        val service = Class.forName("android.net.IConnectivityManager\$Stub").getMethod("asInterface", IBinder::class.java)
            .invoke(null, b) ?: throw IllegalStateException("No connectivity service")
        return b to service
    }

    private fun getProperty(name: String): String? = try {
        Class.forName("android.os.SystemProperties").getMethod("get", String::class.java).invoke(null, name) as String
    } catch (e: Throwable) {
        null
    }

    private fun setProperty(name: String, value: String): Boolean = try {
        Class.forName("android.os.SystemProperties").getMethod("set", String::class.java, String::class.java)
            .invoke(null, name, value)
        getProperty(name) == value
    } catch (e: Throwable) {
        Logger.warn("NetworkSplit: cannot set $name: $e")
        false
    }

    // ConnectivityService checks that the package belongs to the caller: the shell's (or root's), not Athena's
    /** Calls system services as the shell (or root) package, not as Athena */
    class ShellContext(base: Context) : ContextWrapper(base) {
        private val pkg = if (Process.myUid() == 0) "root" else "com.android.shell"
        override fun getPackageName(): String = pkg
        override fun getOpPackageName(): String = pkg
        override fun getAttributionTag(): String? = null
        override fun getApplicationContext(): Context = this
        override fun getSystemService(name: String): Any? = null
        override fun getApplicationInfo(): ApplicationInfo = ApplicationInfo().also {
            it.packageName = pkg
            it.uid = Process.myUid()
            it.targetSdkVersion = Build.VERSION.SDK_INT
        }
    }

    companion object {
        private const val IDLE = "idle"
        private const val BLOCKING = "blocking"
        private const val ALLOWING = "allowing"
        private const val FAILED = "failed"

        private const val OEM_DENY_2 = 8
        private const val TRANSPORT_SATELLITE = 10
        private const val OWNER_PROP = "debug.athena.split_chain"
        private val ON_CHAIN = Regex("""^\s*(\d+)\s.*\bOEM_DENY_2_MATCH\b""")

        private const val HOLD_MS = 3_000L
        private const val MAX_HOLD_MS = 60_000L
        private const val FLAP_WINDOW_MS = 60_000L
        private const val FLAPS = 3
        private const val CALM_MS = 300_000L
        private const val RETRY_MS = 5_000L
        private const val FROZEN_MS = 1_000L
        private const val UID_FROZEN = 1
    }
}
