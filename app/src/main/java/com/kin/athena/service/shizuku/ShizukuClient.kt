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

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.DeadObjectException
import android.os.IBinder
import android.os.RemoteException
import com.kin.athena.BuildConfig
import com.kin.athena.core.logging.Logger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku

/** Shizuku's client library: the binder, the permission and Athena's user service. */
class ShizukuClient(private val context: Context) : ShizukuLink {

    @Volatile
    private var listener: ShizukuLink.Listener? = null

    @Volatile
    private var backend: UserServiceBackend? = null

    // The bind waiting for its connection, if any
    @Volatile
    private var pending: CompletableDeferred<UserServiceBackend>? = null

    // Set when Athena unbinds, so the disconnect it causes is not taken for a crash
    @Volatile
    private var expectDisconnect = false

    // Whether the user service of versions before the tag was asked to stop, once per process
    @Volatile
    private var legacyRemoved = false

    private val args by lazy {
        Shizuku.UserServiceArgs(ComponentName(context.packageName, ShizukuFirewallUserService::class.java.name))
            // The record key: stable even if R8 renames the class
            .tag(SERVICE_TAG)
            .processNameSuffix("firewall_service")
            // Survives Athena's process, so the rules can be checked and changed at once when Athena comes back
            .daemon(true)
            .debuggable(BuildConfig.DEBUG)
            // A new version makes Shizuku replace a user service that still runs an older Athena's code
            .version(serviceVersion())
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, service: IBinder) {
            val connected = UserServiceBackend(IShizukuFirewallService.Stub.asInterface(service))
            backend = connected
            Logger.debug { "[Shizuku] user service connected" }
            val waiting = pending
            if (waiting != null && !waiting.isCompleted) waiting.complete(connected) else listener?.onServiceConnected()
        }

        override fun onServiceDisconnected(name: ComponentName) {
            backend = null
            Logger.debug { "[Shizuku] user service disconnected expected=$expectDisconnect" }
            if (expectDisconnect) expectDisconnect = false else listener?.onServiceDisconnected()
        }
    }

    override fun isBinderAlive(): Boolean = try {
        Shizuku.pingBinder()
    } catch (e: Exception) {
        false
    }

    override fun serverVersion(): Int = try {
        Shizuku.getVersion()
    } catch (e: Exception) {
        -1
    }

    override fun hasPermission(): Boolean = try {
        Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    } catch (e: Exception) {
        false
    }

    override fun requestPermission() {
        try {
            if (isBinderAlive() && !hasPermission()) Shizuku.requestPermission(PERMISSION_REQUEST)
        } catch (e: Exception) {
            Logger.warn("[Shizuku] permission request failed: ${e.message}")
        }
    }

    override suspend fun connect(timeoutMs: Long): FirewallBackend? {
        backend?.let { return it }
        removeLegacyService()
        expectDisconnect = false
        val waiting = CompletableDeferred<UserServiceBackend>()
        pending = waiting
        try {
            Shizuku.bindUserService(args, connection)
        } catch (e: Exception) {
            Logger.warn("[Shizuku] bindUserService failed: ${e.message}")
            pending = null
            return null
        }
        val connected = withTimeoutOrNull(timeoutMs) { waiting.await() }
        pending = null
        if (connected == null) {
            // Shizuku accepted the bind but the service never started: start over at the next trigger
            disconnect()
        }
        return connected
    }

    override fun connected(): FirewallBackend? = backend

    override fun disconnect() {
        backend = null
        expectDisconnect = true
        try {
            Shizuku.unbindUserService(args, connection, true)
        } catch (e: Exception) {
            Logger.debug { "[Shizuku] unbindUserService: ${e.message}" }
        }
    }

    /**
     * Earlier versions bound the user service without a tag and never changed its version: Shizuku keeps that one
     * running, with their code, debuggable, until it restarts. Removing its record stops it; nothing starts.
     */
    private fun removeLegacyService() {
        if (legacyRemoved) return
        legacyRemoved = true
        try {
            val legacy = Shizuku.UserServiceArgs(ComponentName(context.packageName, ShizukuFirewallUserService::class.java.name))
            Shizuku.unbindUserService(legacy, null, true)
        } catch (e: Exception) {
            Logger.debug { "[Shizuku] legacy user service not removed: ${e.message}" }
        }
    }

    override fun setListener(listener: ShizukuLink.Listener) {
        this.listener = listener
        Shizuku.addBinderReceivedListenerSticky { listener.onBinderReceived() }
        Shizuku.addBinderDeadListener {
            backend = null
            listener.onBinderDead()
        }
        Shizuku.addRequestPermissionResultListener { _, grantResult ->
            listener.onPermissionResult(grantResult == PackageManager.PERMISSION_GRANTED)
        }
    }

    /**
     * The user service's version. Release: the version code with a revision of the service's code. Debug and test
     * builds keep one version code over many builds, so the install time: the same for every bind of one install, new
     * after each one (a version that changed between binds would make Shizuku restart the service every time).
     */
    private fun serviceVersion(): Int {
        if (!BuildConfig.DEBUG) return BuildConfig.VERSION_CODE * 100 + SERVICE_REVISION
        return try {
            (context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime / 1000 % Int.MAX_VALUE).toInt()
        } catch (e: PackageManager.NameNotFoundException) {
            BuildConfig.VERSION_CODE * 100 + SERVICE_REVISION
        }
    }

    private companion object {
        const val SERVICE_TAG = "athena-firewall"
        // Raise when ShizukuFirewallUserService changes within one version code
        const val SERVICE_REVISION = 3
        const val PERMISSION_REQUEST = 7301
    }
}

/** The AIDL client of [ShizukuFirewallUserService], turning its Bundles and binder errors into the controller's types. */
private class UserServiceBackend(private val service: IShizukuFirewallService) : FirewallBackend {

    override fun sync(
        denyAppIds: IntArray,
        releaseAppIds: IntArray,
        meteredAppIds: IntArray,
        meteredReleaseAppIds: IntArray,
        wifiAppIds: IntArray,
        enableChain: Boolean
    ): SyncResult {
        val bundle = call { service.sync(denyAppIds, releaseAppIds, meteredAppIds, meteredReleaseAppIds, wifiAppIds, enableChain) }
        return SyncResult(
            users = bundle.getIntArray(ShizukuFirewallUserService.KEY_USERS) ?: IntArray(0),
            chainBefore = bundle.getInt(ShizukuFirewallUserService.KEY_CHAIN_BEFORE, FirewallChain.UNKNOWN),
            failed = failures(bundle, ShizukuFirewallUserService.KEY_FAILED_UIDS, ShizukuFirewallUserService.KEY_FAILED_WHY),
            chainError = bundle.getString(ShizukuFirewallUserService.KEY_CHAIN_ERROR),
            error = bundle.getString(ShizukuFirewallUserService.KEY_ERROR),
            meteredFailed = failures(bundle, ShizukuFirewallUserService.KEY_METERED_FAILED_UIDS, ShizukuFirewallUserService.KEY_METERED_FAILED_WHY)
        )
    }

    override fun snapshot(appIds: IntArray, meteredAppIds: IntArray, listAll: Boolean): ChainSnapshot {
        val bundle = call { service.snapshot(appIds, meteredAppIds, listAll) }
        return ChainSnapshot(
            users = bundle.getIntArray(ShizukuFirewallUserService.KEY_USERS) ?: IntArray(0),
            chain = bundle.getInt(ShizukuFirewallUserService.KEY_CHAIN, FirewallChain.UNKNOWN),
            uids = bundle.getIntArray(ShizukuFirewallUserService.KEY_UIDS) ?: IntArray(0),
            rules = bundle.getIntArray(ShizukuFirewallUserService.KEY_RULES) ?: IntArray(0),
            denied = bundle.getIntArray(ShizukuFirewallUserService.KEY_DENIED),
            verify = bundle.getString(ShizukuFirewallUserService.KEY_VERIFY) ?: ChainSnapshot.VERIFY_NONE,
            error = bundle.getString(ShizukuFirewallUserService.KEY_ERROR),
            meteredUids = bundle.getIntArray(ShizukuFirewallUserService.KEY_METERED_UIDS) ?: IntArray(0),
            meteredRules = bundle.getIntArray(ShizukuFirewallUserService.KEY_METERED_RULES) ?: IntArray(0),
            meteredVerify = bundle.getString(ShizukuFirewallUserService.KEY_METERED_VERIFY) ?: ChainSnapshot.VERIFY_NONE,
            wifi = bundle.getIntArray(ShizukuFirewallUserService.KEY_WIFI) ?: IntArray(0),
            wifiWatcher = bundle.getString(ShizukuFirewallUserService.KEY_WIFI_WATCHER)
        )
    }

    private fun failures(bundle: Bundle, uidsKey: String, whyKey: String): Map<Int, String> {
        val uids = bundle.getIntArray(uidsKey) ?: IntArray(0)
        val why = bundle.getStringArray(whyKey) ?: emptyArray()
        return uids.indices.associate { uids[it] to (why.getOrNull(it) ?: "?") }
    }

    override fun setChainEnabled(enabled: Boolean): String? = callNullable { service.setChainEnabled(enabled) }

    override fun executeCommand(command: String): String = callNullable { service.executeCommand(command) } ?: ""

    override fun watchPrivateDns(packageName: String, host: String?, previousMode: String?, previousHost: String?, writtenMode: String?): String =
        callNullable { service.watchPrivateDns(packageName, host, previousMode, previousHost, writtenMode) } ?: ShizukuFirewallUserService.NO_WATCHDOG

    /** A null answer comes from a user service that does not know the call: an older Athena's, still running */
    private fun call(block: () -> Bundle?): Bundle =
        callNullable(block) ?: throw ShizukuBackendException("The user service gave no answer", dead = false)

    private fun <T> callNullable(block: () -> T): T = try {
        block()
    } catch (e: DeadObjectException) {
        throw ShizukuBackendException(e.toString(), dead = true)
    } catch (e: RemoteException) {
        throw ShizukuBackendException(e.toString(), dead = false)
    } catch (e: RuntimeException) {
        throw ShizukuBackendException(e.toString(), dead = false)
    }
}
