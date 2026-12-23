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

import android.os.SystemClock
import com.kin.athena.core.logging.Logger
import com.kin.athena.domain.model.AccessRow
import com.kin.athena.service.firewall.utils.FirewallStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong

/** What the Shizuku firewall is doing, for the shield and the status line. */
sealed class ShizukuState {
    /** Not wanted, nothing of Athena's on the chain */
    data object Off : ShizukuState()
    data class Unsupported(val reason: Reason) : ShizukuState() {
        enum class Reason { ANDROID_VERSION, SHIZUKU_VERSION }
    }
    /** Wanted, but Shizuku is not running */
    data object WaitingForShizuku : ShizukuState()
    data object NeedsPermission : ShizukuState()
    data object Applying : ShizukuState()
    data class Enforced(val summary: Summary) : ShizukuState()
    /** Applied, but some blocks did not reach the kernel */
    data class Partial(val summary: Summary) : ShizukuState()
    /** Shizuku stopped while the rules were in force: they stay until a reboot, changes wait for Shizuku */
    data object Frozen : ShizukuState()
    data class Failed(val reason: FailReason, val detail: String?) : ShizukuState()
    data object Releasing : ShizukuState()
    /** Turned off, but Athena's blocks can't be removed until Shizuku runs (or has the permission) again */
    data class ReleasePending(val needsPermission: Boolean) : ShizukuState()
    /** Turned off, but some blocks could not be removed */
    data class StopFailed(val detail: String?) : ShizukuState()

    /**
     * [blockedAll], [blockedMobile], [blockedWifi]: apps in force per network ([enforced] + [unverified] in all).
     * [wifiWatcher]: null without Wi-Fi-only apps, else WIFI_WATCHER_BLOCKING, _ALLOWING or _FAILED.
     */
    data class Summary(
        val enforced: Int,
        val unverified: Int,
        val failed: Int,
        val notBlockable: Int,
        val blockedAll: Int = 0,
        val blockedMobile: Int = 0,
        val blockedWifi: Int = 0,
        val wifiWatcher: String? = null
    )

    enum class FailReason { SERVICE_TIMEOUT, SERVICE_STOPPED, NOT_RESPONDING, NO_PERMISSION, API_MISSING, CHAIN_OFF, ERROR }

    /** The shield: ON only while the rules are in force, OFF while they are not, LOADING in between */
    fun toFirewallStatus(): FirewallStatus = when (this) {
        is Enforced, is Partial -> FirewallStatus.ONLINE
        Applying, Releasing, Frozen, is ReleasePending, is StopFailed -> FirewallStatus.LOADING(0.5f)
        Off, is Unsupported, WaitingForShizuku, NeedsPermission, is Failed -> FirewallStatus.OFFLINE
    }
}

/** The Shizuku client library as the controller uses it. */
interface ShizukuLink {
    fun isBinderAlive(): Boolean
    fun serverVersion(): Int
    fun hasPermission(): Boolean
    fun requestPermission()
    /** Binds Athena's user service and waits for it, null if it did not connect within [timeoutMs] */
    suspend fun connect(timeoutMs: Long): FirewallBackend?
    /** The bound user service, null if none */
    fun connected(): FirewallBackend?
    /** Unbinds and stops the user service */
    fun disconnect()
    /** Registers the Shizuku listeners; the binder-received one fires at once if Shizuku already runs */
    fun setListener(listener: Listener)

    /** Called on the main thread */
    interface Listener {
        fun onBinderReceived()
        fun onBinderDead()
        fun onPermissionResult(granted: Boolean)
        fun onServiceConnected()
        fun onServiceDisconnected()
    }
}

/** Athena's user service. Each call is one binder transaction and throws [ShizukuBackendException] on failure. */
interface FirewallBackend {
    fun sync(
        denyAppIds: IntArray,
        releaseAppIds: IntArray,
        meteredAppIds: IntArray,
        meteredReleaseAppIds: IntArray,
        wifiAppIds: IntArray,
        enableChain: Boolean
    ): SyncResult
    fun snapshot(appIds: IntArray, meteredAppIds: IntArray, listAll: Boolean): ChainSnapshot
    fun setChainEnabled(enabled: Boolean): String?
    fun executeCommand(command: String): String
    /** See PrivateDnsWatchdog.watch: null [host] stops it. Returns its status */
    fun watchPrivateDns(packageName: String, host: String?, previousMode: String?, previousHost: String?, writtenMode: String?): String
}

/** [dead]: the user service process is gone */
class ShizukuBackendException(message: String, val dead: Boolean) : Exception(message)

/**
 * What the controller keeps in Settings. [owned] (OEM_DENY_3) is null until the first apply; [ownedMetered] and
 * [ownedWifi]: the app ids Athena put on the metered deny and handed to the network split; [updated]: Athena was
 * updated at least once, so an earlier version may have left deny bits that the first apply removes.
 * [runStateUnknown]: the settings come from 1.80, which did not save whether the firewall ran ([wanted] is false).
 */
data class StoredShizukuState(
    val wanted: Boolean,
    val owned: Set<Int>?,
    val chainFoundOff: Boolean,
    val updated: Boolean = true,
    val ownedMetered: Set<Int> = emptySet(),
    val ownedWifi: Set<Int> = emptySet(),
    val runStateUnknown: Boolean = false
) {
    val ownsNothing: Boolean get() = owned.isNullOrEmpty() && ownedMetered.isEmpty() && ownedWifi.isEmpty()
}

/** The app list, Android's packages and the Settings the controller reads and writes. */
interface ShizukuRuleStore {
    /** The app list's rows and the apps without a row that the defaults block; null if either could not be read */
    suspend fun accessRows(): List<AccessRow>?
    fun observeAccessRows(): Flow<List<AccessRow>>
    /** Package -> uid as Android has it now, null if the list looks incomplete */
    fun packageUids(): Map<String, Int>?
    /** Null if Settings could not be read */
    suspend fun loadState(): StoredShizukuState?
    /** Writes the owned app ids and the chain flag durably before it returns; false if that failed */
    suspend fun saveState(transform: (StoredShizukuState) -> StoredShizukuState): Boolean
    /** Saves whether 1.80's firewall ran, unless a start or stop decided since; false if that failed */
    suspend fun saveRunState(running: Boolean): Boolean
}

/** What only runs while the Shizuku firewall is active: the package receiver and the periodic check. */
interface ShizukuPlatform {
    fun setActive(active: Boolean)
}

/**
 * Keeps Android's OEM_DENY_3 chain in line with Athena's app list in Shizuku mode. The app list is the truth and the
 * kernel a cache: every trigger (start, stop, Shizuku coming up, the user service connecting, a rule or package
 * change, the periodic check) only asks for a reconcile, and one worker runs them one after the other, a burst
 * becoming one run. A reconcile computes the whole deny set from the database and Android's uids, records it as
 * Athena's before writing, writes it in one call to the user service and reads it back in a second one.
 */
class ShizukuFirewallController(
    private val link: ShizukuLink,
    private val store: ShizukuRuleStore,
    private val platform: ShizukuPlatform,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher,
    private val sdkInt: Int,
    private val timing: Timing = Timing()
) : ShizukuLink.Listener {

    data class Timing(
        val bindTimeoutMs: Long = 10_000L,
        val retryDelayMs: Long = 2_000L,
        val watchdogMs: Long = 15_000L,
        val debounceMs: Long = 300L,
        val crashWindowMs: Long = 60_000L,
        val now: () -> Long = { SystemClock.elapsedRealtime() }
    )

    private val _state = MutableStateFlow<ShizukuState>(ShizukuState.Off)
    val state: StateFlow<ShizukuState> = _state.asStateFlow()

    private val _appStatus = MutableStateFlow<Map<String, AppStatus>>(emptyMap())
    /** Package -> how its block reached the kernel, for the rows the last reconcile denied or could not deny */
    val appStatus: StateFlow<Map<String, AppStatus>> = _appStatus.asStateFlow()

    private val _wanted = MutableStateFlow(false)
    /** Whether the user wants the Shizuku firewall on */
    val wanted: StateFlow<Boolean> = _wanted.asStateFlow()

    // Set by start and stop in this process; until then Settings decide (useShizukuMode and firewallRunning)
    @Volatile
    private var wantedOverride: Boolean? = null

    private val signal = Channel<Unit>(Channel.CONFLATED)
    private val reasons = LinkedHashSet<String>()
    private val requested = AtomicLong(0)
    private val done = MutableStateFlow(0L)
    private val loaded = CompletableDeferred<Unit>()
    private var attached = false

    // Worker only
    private var active = false
    private var partialRetried = false

    // A stop in this process not finished yet: it also turns off the chain Athena turned on, even with no app denied
    @Volatile
    private var stopPending = false

    // Main thread: when the user service went away without Athena asking, so one that keeps dying is not rebound forever
    private val serviceLosses = ArrayDeque<Long>()
    @Volatile
    private var serviceCrashing = false

    /** Starts the worker and the triggers. Once, from Application.onCreate in the main process. */
    fun attach() {
        if (attached) return
        attached = true
        scope.launch(io) {
            store.loadState()?.let { if (wantedOverride == null) _wanted.value = it.wanted }
            loaded.complete(Unit)
        }
        scope.launch(io) { worker() }
        // Any change to the access columns, from any writer: list, details, notification, bulk defaults, restore
        scope.launch(io) {
            wanted.collectLatest { on ->
                if (on) {
                    store.observeAccessRows().distinctUntilChanged().drop(1).collectLatest {
                        delay(timing.debounceMs)
                        requestReconcile("rules")
                    }
                }
            }
        }
        link.setListener(this)
        requestReconcile("attach")
    }

    /** The user turned the firewall on or off in Shizuku mode. */
    fun setWanted(on: Boolean) {
        Logger.debug { "[Shizuku] wanted=$on by ${Logger.caller()}" }
        wantedOverride = on
        _wanted.value = on
        stopPending = !on
        serviceCrashing = false
        requestReconcile(if (on) "start" else "stop")
    }

    /** Asks for a reconcile and returns its ticket for [awaitReconcile]. Any thread. */
    fun requestReconcile(reason: String): Long {
        val ticket = synchronized(reasons) {
            reasons += reason
            requested.incrementAndGet()
        }
        signal.trySend(Unit)
        return ticket
    }

    /** Waits until the reconcile of [ticket], or a later one, ran. */
    suspend fun awaitReconcile(ticket: Long) {
        done.first { it >= ticket }
    }

    /** Waits until [wanted] holds what Settings say, after a process start. */
    suspend fun awaitLoaded() = loaded.await()

    /** The bound user service, for the connection log and the Private DNS permission */
    fun userService(): FirewallBackend? = link.connected()

    /** Asks Shizuku for its permission, the status line's action */
    fun requestPermission() = link.requestPermission()

    /** Whether Shizuku's binder is here */
    fun hasShizuku(): Boolean = link.isBinderAlive()

    /** A Wi-Fi network came or went: read the blocks again once the Wi-Fi watcher has followed */
    fun onWifiChanged() {
        scope.launch {
            delay(WIFI_CHECK_DELAY_MS)
            requestReconcile(REASON_NETWORK)
        }
    }

    override fun onBinderReceived() {
        serviceCrashing = false
        requestReconcile("binder")
    }

    override fun onBinderDead() {
        requestReconcile("binder-dead")
    }

    override fun onPermissionResult(granted: Boolean) {
        if (granted) requestReconcile("permission")
    }

    override fun onServiceConnected() {
        requestReconcile("service")
    }

    override fun onServiceDisconnected() {
        val now = timing.now()
        serviceLosses.addLast(now)
        while (serviceLosses.isNotEmpty() && now - serviceLosses.first() > timing.crashWindowMs) serviceLosses.removeFirst()
        if (serviceLosses.size >= MAX_SERVICE_LOSSES) serviceCrashing = true
        Logger.warn("[Shizuku] user service disconnected losses=${serviceLosses.size} crashing=$serviceCrashing")
        scope.launch {
            delay(timing.retryDelayMs)
            requestReconcile("service-lost")
        }
    }

    private suspend fun worker() {
        loaded.await()
        for (unit in signal) {
            val upTo: Long
            val why: String
            synchronized(reasons) {
                upTo = requested.get()
                why = reasons.joinToString(",")
                reasons.clear()
            }
            // A binder call to a Shizuku that does not answer blocks this coroutine: say so while it waits
            val watchdog = scope.launch {
                delay(timing.watchdogMs)
                Logger.warn("[Shizuku] no answer from Shizuku for ${timing.watchdogMs} ms why=$why")
                publish(if (_wanted.value) ShizukuState.Failed(ShizukuState.FailReason.NOT_RESPONDING, null) else ShizukuState.StopFailed(null))
            }
            try {
                runOnce(why, attempt = 0)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.error("[Shizuku] reconcile why=$why failed: ${e.message}", e)
            } finally {
                watchdog.cancel()
            }
            dropRepeatsOfFailedBind()
            done.value = maxOf(done.value, upTo)
        }
    }

    /**
     * After a bind that timed out, the starts and triggers that came in meanwhile (one tap can send two starts) would
     * only bind again and keep the error away for another timeout. They are dropped; a stop or a retry tap is not.
     */
    private fun dropRepeatsOfFailedBind() {
        val failed = _state.value as? ShizukuState.Failed ?: return
        if (failed.reason != ShizukuState.FailReason.SERVICE_TIMEOUT) return
        synchronized(reasons) {
            if (reasons.isEmpty() || reasons.any { it == "stop" || it == "retry" }) return
            Logger.debug { "[Shizuku] dropping reconciles after the failed bind: $reasons" }
            reasons.clear()
            signal.tryReceive()
            done.value = maxOf(done.value, requested.get())
        }
    }

    private suspend fun runOnce(why: String, attempt: Int) {
        var stored = store.loadState() ?: run {
            Logger.warn("[Shizuku] reconcile why=$why skipped: settings unreadable")
            return
        }
        if (stored.runStateUnknown && wantedOverride == null) {
            stored = runStateFrom180(why) ?: return
        }
        val wanted = wantedOverride ?: stored.wanted
        _wanted.value = wanted
        setActive(wanted || !stored.ownsNothing)
        if (!wanted && stored.ownsNothing) {
            // Nothing to release; the chain is turned off only through a user service that is still bound
            val bound = link.connected()
            if (stopPending && bound != null && link.isBinderAlive()) release(bound, stored, why, attempt) else off()
            return
        }
        val backend = prepare(wanted) ?: return
        if (wanted) apply(backend, stored, why, attempt) else release(backend, stored, why, attempt)
    }

    /**
     * 1.80 did not save whether its firewall ran. Its start turned chain 3 (OEM_DENY_3) on and its stop turned it off,
     * so the chain says it. Saved as the run state; the reconcile then takes over 1.80's blocks or stays off. Until
     * Shizuku can be asked, the shield stays off and nothing is written.
     */
    private suspend fun runStateFrom180(why: String): StoredShizukuState? {
        val running = if (sdkInt < MIN_SDK) {
            false
        } else {
            if (!link.isBinderAlive() || link.serverVersion() < MIN_SHIZUKU_VERSION || !link.hasPermission()) {
                Logger.warn("[Shizuku] reconcile why=$why: run state of 1.80 waits for Shizuku")
                off()
                return null
            }
            val backend = link.connected() ?: link.connect(timing.bindTimeoutMs) ?: run {
                Logger.warn("[Shizuku] reconcile why=$why: run state of 1.80 not read, the user service did not connect")
                off()
                return null
            }
            val chain = try {
                backend.snapshot(IntArray(0), IntArray(0), false).chain
            } catch (e: ShizukuBackendException) {
                Logger.warn("[Shizuku] reconcile why=$why: run state of 1.80 not read: ${e.message}")
                FirewallChain.UNKNOWN
            }
            if (chain == FirewallChain.UNKNOWN) {
                off()
                return null
            }
            chain == 1
        }
        if (!store.saveRunState(running)) return null
        Logger.warn("[Shizuku] reconcile why=$why run state of 1.80 from the chain: running=$running")
        return store.loadState()
    }

    /** The user service, or null after publishing why there is none */
    private suspend fun prepare(wanted: Boolean): FirewallBackend? {
        if (sdkInt < MIN_SDK) {
            if (wanted) publish(ShizukuState.Unsupported(ShizukuState.Unsupported.Reason.ANDROID_VERSION)) else off()
            return null
        }
        if (!link.isBinderAlive()) {
            if (link.connected() != null) link.disconnect()
            val current = _state.value
            publish(
                when {
                    !wanted -> ShizukuState.ReleasePending(needsPermission = false)
                    // The kernel keeps what was applied: neither OFF nor a change of the user's intent
                    isApplied(current) || current == ShizukuState.Frozen || current == ShizukuState.Applying -> ShizukuState.Frozen
                    else -> ShizukuState.WaitingForShizuku
                }
            )
            return null
        }
        if (link.serverVersion() < MIN_SHIZUKU_VERSION) {
            publish(if (wanted) ShizukuState.Unsupported(ShizukuState.Unsupported.Reason.SHIZUKU_VERSION) else ShizukuState.StopFailed(null))
            return null
        }
        if (!link.hasPermission()) {
            publish(if (wanted) ShizukuState.NeedsPermission else ShizukuState.ReleasePending(needsPermission = true))
            return null
        }
        link.connected()?.let { return it }
        if (serviceCrashing) {
            publish(if (wanted) ShizukuState.Failed(ShizukuState.FailReason.SERVICE_STOPPED, null) else ShizukuState.StopFailed(null))
            return null
        }
        if (!isApplied(_state.value)) publish(if (wanted) ShizukuState.Applying else ShizukuState.Releasing)
        return link.connect(timing.bindTimeoutMs) ?: run {
            Logger.warn("[Shizuku] user service did not connect within ${timing.bindTimeoutMs} ms")
            publish(if (wanted) ShizukuState.Failed(ShizukuState.FailReason.SERVICE_TIMEOUT, null) else ShizukuState.StopFailed(null))
            null
        }
    }

    private suspend fun apply(backend: FirewallBackend, stored: StoredShizukuState, why: String, attempt: Int) {
        val startedAt = timing.now()
        // Never an incomplete set: a missing row or package would unblock it
        val rows = store.accessRows() ?: run {
            Logger.warn("[Shizuku] reconcile why=$why skipped: app list unreadable")
            return
        }
        val plan = ShizukuRulePlan.build(rows, store.packageUids()) ?: run {
            Logger.warn("[Shizuku] reconcile why=$why skipped: package list incomplete")
            return
        }
        val owned = stored.owned.orEmpty()
        // A fresh install has nothing of its own on the chain: another app's deny on an allowed app stays
        val seed = stored.owned == null && stored.updated
        val release = plan.releaseFor(owned, stored.ownedWifi, seed)
        val meteredRelease = plan.meteredReleaseFor(stored.ownedMetered)

        if ((why == REASON_PERIODIC || why == REASON_NETWORK) && release.isEmpty() && meteredRelease.isEmpty()) {
            val snapshot = call(backend, why, attempt, wanted = true) { it.snapshot(plan.deny, plan.mobile, false) } ?: return
            if (plan.isInForce(snapshot)) {
                val result = plan.evaluate(SyncResult(snapshot.users, snapshot.chain, emptyMap(), null, null), snapshot, release)
                finishApply(result, snapshot, why, plan, release, meteredRelease, snapshot.users, startedAt)
                return
            }
            Logger.warn("[Shizuku] $why check: chain=${snapshot.chain} does not match the app list, applying again")
        }

        // Recorded as Athena's before the first write, so a crash in between can still be undone
        val saved = store.saveState {
            it.copy(
                owned = owned + plan.deny.toSet() + release.toSet(),
                ownedMetered = stored.ownedMetered + plan.mobile.toSet() + meteredRelease.toSet(),
                ownedWifi = stored.ownedWifi + plan.wifi.toSet()
            )
        }
        if (!saved) {
            Logger.warn("[Shizuku] reconcile why=$why skipped: could not record the app ids")
            return
        }
        if (!isApplied(_state.value)) publish(ShizukuState.Applying)
        val sync = call(backend, why, attempt, wanted = true) {
            it.sync(plan.deny, release, plan.mobile, meteredRelease, plan.wifi, true)
        } ?: return
        val checked = (plan.deny + release).distinct().toIntArray()
        val meteredChecked = (plan.mobile + meteredRelease).distinct().toIntArray()
        val snapshot = call(backend, why, attempt, wanted = true) { it.snapshot(checked, meteredChecked, false) } ?: return
        val result = plan.evaluate(sync, snapshot, release, meteredRelease)
        val recorded = store.saveState {
            it.copy(
                owned = plan.deny.toSet() + result.stillOwned,
                ownedMetered = plan.mobile.toSet() + result.stillOwnedMetered,
                ownedWifi = plan.wifi.toSet(),
                chainFoundOff = if (owned.isEmpty()) sync.chainBefore == 0 else it.chainFoundOff
            )
        }
        if (!recorded) Logger.warn("[Shizuku] could not record the app ids after the apply")
        finishApply(result, snapshot, why, plan, release, meteredRelease, sync.users, startedAt)
    }

    private fun finishApply(
        result: ShizukuEnforcement,
        snapshot: ChainSnapshot,
        why: String,
        plan: ShizukuRulePlan,
        release: IntArray,
        meteredRelease: IntArray,
        users: IntArray,
        startedAt: Long
    ) {
        val watcher = when {
            plan.wifi.isEmpty() -> null
            snapshot.wifiWatcher == WIFI_WATCHER_BLOCKING || snapshot.wifiWatcher == WIFI_WATCHER_ALLOWING -> snapshot.wifiWatcher
            snapshot.wifiWatcher == WIFI_WATCHER_IDLE -> null
            else -> WIFI_WATCHER_FAILED
        }
        val summary = ShizukuState.Summary(
            enforced = result.count(AppEnforcement.ENFORCED),
            unverified = result.count(AppEnforcement.UNVERIFIED),
            failed = result.count(AppEnforcement.FAILED),
            notBlockable = result.count(AppEnforcement.NOT_BLOCKABLE),
            blockedAll = result.blocked(BlockKind.ALL),
            blockedMobile = result.blocked(BlockKind.MOBILE),
            blockedWifi = result.blocked(BlockKind.WIFI),
            wifiWatcher = watcher
        )
        Logger.warn(
            "[Shizuku] reconcile why=$why deny=${plan.deny.size} release=${release.size} mobile=${plan.mobile.size} " +
                "mrelease=${meteredRelease.size} wifi=${plan.wifi.size} users=${users.joinToString(",")} " +
                "verify=${result.verify} mverify=${result.meteredVerify} chain=${result.chain} watcher=${snapshot.wifiWatcher} " +
                "overall=${result.overall} enforced=${summary.enforced} unverified=${summary.unverified} " +
                "failed=${summary.failed} notBlockable=${summary.notBlockable} all=${summary.blockedAll} " +
                "mobileOnly=${summary.blockedMobile} wifiOnly=${summary.blockedWifi} " +
                "reason=${result.reason} ms=${timing.now() - startedAt}"
        )
        _appStatus.value = result.apps
        // The watcher settles a few seconds after a new user service or a new set: read its state again then
        if (plan.wifi.isNotEmpty() && why != REASON_NETWORK) onWifiChanged()
        when (result.overall) {
            ShizukuEnforcement.Overall.ENFORCED -> {
                partialRetried = false
                publish(ShizukuState.Enforced(summary))
            }
            ShizukuEnforcement.Overall.PARTIAL -> {
                if (!partialRetried) {
                    // Once more before showing it: a write can lose a race with a package change
                    partialRetried = true
                    scope.launch {
                        delay(timing.retryDelayMs)
                        requestReconcile("retry")
                    }
                    if (!isApplied(_state.value)) publish(ShizukuState.Applying)
                } else {
                    publish(ShizukuState.Partial(summary))
                }
            }
            ShizukuEnforcement.Overall.FAILED -> publish(ShizukuState.Failed(classify(result.reason), result.reason))
        }
    }

    /** Stop: releases only what Athena denied, then turns the chain off if nothing else is denied on it. */
    private suspend fun release(backend: FirewallBackend, stored: StoredShizukuState, why: String, attempt: Int) {
        val owned = (stored.owned.orEmpty() + stored.ownedWifi).sorted().toIntArray()
        val ownedMetered = stored.ownedMetered.sorted().toIntArray()
        publish(ShizukuState.Releasing)
        val sync = call(backend, why, attempt, wanted = false) {
            it.sync(IntArray(0), owned, IntArray(0), ownedMetered, IntArray(0), false)
        } ?: return
        val snapshot = call(backend, why, attempt, wanted = false) { it.snapshot(owned, ownedMetered, true) } ?: return
        val stillDenied = owned.filter { appId ->
            sync.users.any { user ->
                val uid = FirewallChain.uidOf(user, appId)
                sync.failed.containsKey(uid) || snapshot.ruleOf(uid) == FirewallChain.RULE_DENY
            }
        }.toSet()
        val stillMetered = ownedMetered.filter { appId ->
            sync.users.any { user ->
                val uid = FirewallChain.uidOf(user, appId)
                sync.meteredFailed.containsKey(uid) || snapshot.meteredRuleOf(uid) == FirewallChain.RULE_DENY
            }
        }.toSet()
        if (sync.error != null || stillDenied.isNotEmpty() || stillMetered.isNotEmpty()) {
            store.saveState {
                if (sync.error != null) it else it.copy(owned = stillDenied, ownedMetered = stillMetered, ownedWifi = emptySet())
            }
            val detail = sync.error ?: (sync.failed.values + sync.meteredFailed.values).firstOrNull() ?: ShizukuRulePlan.NOT_DENIED
            Logger.warn(
                "[Shizuku] stop why=$why failed: ${stillDenied.size} of ${owned.size} still denied, " +
                    "${stillMetered.size} of ${ownedMetered.size} still on the metered deny: $detail"
            )
            publish(ShizukuState.StopFailed(detail))
            return
        }
        // Another app's denials need the chain on; without the full list, only turn off what Athena found off
        val othersDenied = snapshot.denied
        val disable = if (othersDenied != null) othersDenied.isEmpty() else stored.chainFoundOff
        val chainError = if (disable) {
            try {
                backend.setChainEnabled(false)
            } catch (e: ShizukuBackendException) {
                e.message
            }
        } else null
        if (!store.saveState { it.copy(owned = emptySet(), ownedMetered = emptySet(), ownedWifi = emptySet()) }) {
            publish(ShizukuState.StopFailed(null))
            return
        }
        Logger.warn(
            "[Shizuku] stop why=$why released=${owned.size} metered=${ownedMetered.size} users=${sync.users.joinToString(",")} " +
                "othersDenied=${othersDenied?.size} chainOff=$disable chainError=$chainError"
        )
        off()
    }

    /** One user service call. On failure it publishes the state and returns null, after one rebind for a dead service. */
    private suspend fun <T> call(backend: FirewallBackend, why: String, attempt: Int, wanted: Boolean, block: (FirewallBackend) -> T): T? {
        return try {
            block(backend)
        } catch (e: ShizukuBackendException) {
            Logger.warn("[Shizuku] user service call failed why=$why dead=${e.dead}: ${e.message}")
            link.disconnect()
            if (e.dead && attempt == 0 && link.isBinderAlive()) {
                runOnce(why, attempt + 1)
            } else {
                publish(
                    when {
                        !wanted -> ShizukuState.StopFailed(e.message)
                        !link.isBinderAlive() -> ShizukuState.Frozen
                        else -> ShizukuState.Failed(if (e.dead) ShizukuState.FailReason.SERVICE_STOPPED else ShizukuState.FailReason.ERROR, e.message)
                    }
                )
            }
            null
        }
    }

    private fun off() {
        stopPending = false
        _appStatus.value = emptyMap()
        partialRetried = false
        if (link.connected() != null) link.disconnect()
        setActive(false)
        publish(ShizukuState.Off)
    }

    private fun setActive(on: Boolean) {
        if (on == active) return
        active = on
        platform.setActive(on)
    }

    private fun publish(state: ShizukuState) {
        if (_state.value != state) Logger.debug { "[Shizuku] state ${_state.value} -> $state" }
        _state.value = state
    }

    private fun isApplied(state: ShizukuState) = state is ShizukuState.Enforced || state is ShizukuState.Partial

    private fun classify(reason: String?): ShizukuState.FailReason = when {
        reason == null -> ShizukuState.FailReason.ERROR
        reason == ShizukuRulePlan.CHAIN_OFF -> ShizukuState.FailReason.CHAIN_OFF
        reason.contains("SecurityException") -> ShizukuState.FailReason.NO_PERMISSION
        reason.contains("ClassNotFoundException") || reason.contains("NoSuchMethodException") ||
            reason.contains("UnsupportedOperationException") -> ShizukuState.FailReason.API_MISSING
        else -> ShizukuState.FailReason.ERROR
    }

    companion object {
        /** Android 13: the first with the binder API for the chain (setUidFirewallRule, setFirewallChainEnabled) */
        const val MIN_SDK = 33
        /** Shizuku API 11: user services */
        const val MIN_SHIZUKU_VERSION = 11
        const val REASON_PERIODIC = "periodic"
        const val REASON_NETWORK = "network"
        const val WIFI_WATCHER_BLOCKING = "blocking"
        const val WIFI_WATCHER_ALLOWING = "allowing"
        const val WIFI_WATCHER_FAILED = "failed"
        private const val WIFI_WATCHER_IDLE = "idle"
        private const val MAX_SERVICE_LOSSES = 3
        // The watcher lets go of an app 3 s after Wi-Fi is gone
        private const val WIFI_CHECK_DELAY_MS = 5_000L
    }
}
