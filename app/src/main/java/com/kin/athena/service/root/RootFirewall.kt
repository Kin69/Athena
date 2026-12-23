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

package com.kin.athena.service.root

import android.content.Context
import android.content.Intent
import android.content.pm.LauncherApps
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.os.UserHandle
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.RootAccess
import com.kin.athena.core.utils.RootShell
import com.kin.athena.core.utils.extensions.reconcileApplications
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.networkFilter.NetworkFilterUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.presentation.screens.home.components.message
import com.kin.athena.presentation.screens.settings.subSettings.dns.root.HostsManager
import com.kin.athena.service.firewall.handler.RuleHandler
import com.kin.athena.service.firewall.utils.FirewallStatus
import com.kin.athena.service.root.dns.RootDnsFilter
import com.kin.athena.service.root.nflog.NflogManager
import com.kin.athena.service.root.service.RootConnectionService
import com.kin.athena.service.utils.manager.FirewallService
import com.kin.athena.service.utils.manager.StartSource
import com.kin.athena.service.utils.notifications.postRootNotification
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

// Everything root mode holds: the rules in the kernel, what the shield shows, and the hosts and logs that go with them
class RootFirewall(
    private val context: Context,
    private val applicationUseCases: ApplicationUseCases,
    private val preferencesUseCases: PreferencesUseCases,
    private val networkFilterUseCases: NetworkFilterUseCases,
    private val networkLogger: NflogManager,
    private val ruleHandler: RuleHandler,
    private val hostsManager: HostsManager,
    private val dnsFilter: RootDnsFilter,
    private val rootWatch: RootWatch,
    private val scope: CoroutineScope
) : FirewallService {

    private val _status = MutableStateFlow<FirewallStatus>(FirewallStatus.OFFLINE)
    val status: StateFlow<FirewallStatus> = _status.asStateFlow()

    // Why the kernel does not hold what was asked for, shown under the search bar
    private val _message = MutableStateFlow<Int?>(null)
    val message: StateFlow<Int?> = _message.asStateFlow()

    private val _notBlockable = MutableStateFlow(0)
    val notBlockable: StateFlow<Int> = _notBlockable.asStateFlow()

    private val mutex = Mutex()
    private var pending: Job? = null
    private val reasons = LinkedHashSet<String>()
    private var watchers: Job? = null
    private val networks = RootNetworks(context) { request("network", NETWORK_DELAY_MS) }

    // Set by start and stop in this process; until then Settings decide
    private var wanted: Boolean? = null
    private var running = false
    private var logging = false
    private var alwaysOn = false

    fun attach() = request("attach", 0)

    fun start() {
        wanted = true
        request("start", 0)
    }

    fun stop() {
        wanted = false
        request("stop", 0)
    }

    // Another mode takes over: nothing of root mode may stay under it
    fun leave() {
        wanted = false
        request("leave", 0)
    }

    // Debug: removes Athena's rules also when nothing says they are there
    fun clear() {
        wanted = false
        request("clear", 0)
    }

    fun retry() = request("retry", 0)

    fun check() = request("check", 0)

    /** Waits until the requests made so far have run. */
    suspend fun awaitIdle() {
        while (true) {
            val job = synchronized(this) { pending } ?: return
            job.join()
            if (synchronized(this) { pending } === job) return
        }
    }

    override fun updateRules(application: Application?) = request("rules", RULES_DELAY_MS)

    override fun startService(context: Context) {
        start()
        RootConnectionService.start(context, StartSource.USER)
    }

    override fun stopService(context: Context) {
        stop()
        context.stopService(Intent(context, RootConnectionService::class.java))
    }

    // The switch is read back from Settings, so it is saved before this is called (SettingsViewModel.update)
    override fun updateLogs(enabled: Boolean) = request("logs", 0)

    override fun updateScreen(value: Boolean) {}

    override suspend fun updateDomains(progressCallback: (suspend (Int) -> Unit)?) {
        // Off: the hosts file and the DNS filter's rules are written at the next start
        mutex.withLock {
            if (running) withContext(NonCancellable) {
                hostsManager.apply()
                dnsFilter.apply()
            }
        }
    }

    override fun updateHttpSettings() = request("settings", 0)

    override fun updateCaptivePortalDns() {
        Logger.debug { "[Root] updateCaptivePortalDns: root mode leaves DNS to the network" }
    }

    override fun setDnsBlocking(enabled: Boolean) = ruleHandler.setDnsBlocking(enabled)

    override fun isDnsBlockingEnabled(): Boolean = ruleHandler.isDnsBlockingEnabled()

    // The last request runs last, with the reasons of those it replaced; one that already runs is never cut off halfway
    @Synchronized
    private fun request(why: String, delayMs: Long) {
        reasons += why
        pending?.cancel()
        pending = scope.launch(Dispatchers.IO) {
            delay(delayMs)
            mutex.withLock {
                val whys = synchronized(this@RootFirewall) { reasons.toSet().also { reasons.clear() } }
                if (whys.isNotEmpty()) withContext(NonCancellable) { reconcile(whys) }
            }
        }
    }

    private suspend fun reconcile(whys: Set<String>) {
        val why = whys.joinToString(",")
        val startedAt = SystemClock.elapsedRealtime()
        var settings = preferencesUseCases.loadSettings.execute().fold(ifSuccess = { it }, ifFailure = { return })
        if (settings.firewallRunningUnknown && settings.useRootMode == true && wanted == null) {
            if (RootShell.access.value != RootAccess.GRANTED && QUIET.containsAll(whys)) return
            settings = runStateFrom180(why) ?: return
        }
        val boot = bootId()
        // Rules applied in this boot may still be in the kernel; a version without the marker may have left some
        val applied = settings.rootRulesInstalled && settings.rootBootId == boot
        val unknown = settings.rootBootId.isEmpty() && settings.useRootMode == true
        val on = wanted ?: (settings.useRootMode == true && settings.firewallRunning && (applied || unknown))
        // Nothing of Athena's can be in the kernel: no su
        val held = applied || unknown || "clear" in whys
        if (!on && !held) {
            if (settings.rootRulesInstalled) saveInstalled(false, settings.rootBootId)
            rootWatch.forget()
            stopWatching()
            if (running) tearDown()
            return publish(FirewallStatus.OFFLINE, null)
        }
        // Without root only the user's own actions ask su again
        if (RootShell.access.value != RootAccess.GRANTED && QUIET.containsAll(whys)) return

        val kernel = read() ?: return failRoot(on, "start" in whys, why)
        // 1.80's DNS redirect: only in the first run after the upgrade, as other tools add the same kind of rule
        val oldDns = if (unknown) RootRules.oldDns(settings.dnsServer1, settings.dnsServer1v6) else emptySet()
        if (on) enforce(whys, settings, kernel, boot, startedAt, oldDns) else remove(why, kernel, boot, startedAt, oldDns)
    }

    /**
     * 1.80 did not save whether its firewall ran. Its start put its chains behind OUTPUT and its stop flushed them, so
     * the jump is in the kernel exactly when it ran. Saved as firewallRunning; the reconcile then replaces its rules
     * with these in one table write, or removes what is left of them.
     */
    private suspend fun runStateFrom180(why: String): Settings? {
        val kernel = read() ?: run {
            failRoot(false, false, why)
            return null
        }
        val running = RootRules.hasRules(kernel.v4)
        preferencesUseCases.updateSettings.execute {
            // A start or stop since then decided already
            if (it.firewallRunningUnknown) it.copy(firewallRunning = running, firewallRunningUnknown = false) else it
        }.fold(
            ifSuccess = {},
            ifFailure = {
                Logger.error("Failed to save the run state of 1.80: ${it.message}")
                return null
            }
        )
        Logger.warn("RootFirewall: why=$why run state of 1.80 from the kernel: running=$running")
        return preferencesUseCases.loadSettings.execute().fold(ifSuccess = { it }, ifFailure = { null })
    }

    private suspend fun enforce(whys: Set<String>, settings: Settings, before: Kernel, boot: String, startedAt: Long, oldDns: Set<String>) {
        val why = whys.joinToString(",")
        if ("start" in whys) context.packageManager.reconcileApplications(applicationUseCases, by = "root-start")
        val plan = buildPlan(settings, before.users)
        val ips = networkFilterUseCases.getIps.execute().fold(ifSuccess = { it.first() }, ifFailure = { null })
        if (plan == null || ips == null) {
            // A partial list would unblock apps: the rules in force stay
            Logger.warn("RootFirewall: why=$why app list or IP list not readable, rules kept")
            return
        }
        _notBlockable.value = plan.notBlockable.size
        val input = RootInput(
            wifi = plan.wifi,
            data = plan.data,
            users = before.users,
            ownUid = Process.myUid(),
            ips = ips.map { it.ip.trim() }.filter { RootRules.isIp(it) },
            blockPort80 = settings.blockPort80,
            logs = settings.logs,
            interfaces = networks.snapshot()
        )
        val rules4 = RootRules.rules(input, v6 = false)
        val rules6 = RootRules.rules(input, v6 = true)
        var kernel = before
        var ok4 = RootRules.matches(rules4, kernel.v4, kernel.n4, oldDns)
        var ok6 = RootRules.matches(rules6, kernel.v6, kernel.n6, oldDns)
        var attempt = 0
        // Before the first write: a crash from here on leaves a trace for the next process
        if (!settings.rootRulesInstalled || settings.rootBootId != boot) saveInstalled(true, boot)
        if ((!ok4 || !ok6) && _status.value == FirewallStatus.OFFLINE) _status.value = FirewallStatus.LOADING(0.5f)
        while ((!ok4 || !ok6) && attempt < ATTEMPTS) {
            if (attempt > 0) delay(RETRY_DELAY_MS shl attempt)
            attempt++
            if (!ok4) restore("iptables-restore", RootRules.apply(rules4, kernel.v4, kernel.n4, oldDns))
            if (!ok6) restore("ip6tables-restore", RootRules.apply(rules6, kernel.v6, kernel.n6, oldDns))
            kernel = read() ?: return failRoot(true, "start" in whys, why)
            ok4 = RootRules.matches(rules4, kernel.v4, kernel.n4, oldDns)
            ok6 = RootRules.matches(rules6, kernel.v6, kernel.n6, oldDns)
        }
        watch()
        // After the first write, so it never delays the rules: removes them if Athena is uninstalled or its storage
        // cleared while they are in
        if (RootRules.hasRules(kernel.v4) || RootRules.hasRules(kernel.v6)) rootWatch.arm(recheck = whys.any { it in ASK_ALWAYS_ON })
        // With Athena as the Always-on VPN and its lockdown on, Android cuts every app while the VPN is off
        if (whys.any { it in ASK_ALWAYS_ON }) {
            alwaysOn = RootShell.run("settings get secure always_on_vpn_app").stdout().trim() == context.packageName
        }
        val on = RootRules.hasRules(kernel.v4)
        val message = when {
            !ok4 -> R.string.home_root_apply_failed
            !ok6 -> R.string.home_root_ipv6_failed
            alwaysOn -> R.string.home_root_always_on
            RootRules.netdHookMissing(kernel.v4) -> R.string.home_root_netd_missing
            else -> null
        }
        publish(if (on) FirewallStatus.ONLINE else FirewallStatus.OFFLINE, message)
        if (on) {
            // Once per process: the mount outlives a process death, the file is rewritten from the lists. The DNS filter
            // reads the rules written with it; one of an earlier process is replaced
            if (!running) {
                hostsManager.apply()
                dnsFilter.apply()
            }
            running = true
            syncLogs(settings)
        }
        val summary = "RootFirewall: why=$why on v4=$ok4 v6=$ok6 apps=${plan.blockedApps} wifi=${plan.wifi.size} data=${plan.data.size} " +
            "users=${before.users} ifaces=${input.interfaces.size} writes=$attempt ms=${SystemClock.elapsedRealtime() - startedAt}"
        if (ok4 && ok6) Logger.info(summary) else Logger.warn(summary)
    }

    private suspend fun remove(why: String, before: Kernel, boot: String, startedAt: Long, oldDns: Set<String>) {
        var kernel = before
        var attempt = 0
        var clean = RootRules.clean(kernel.v4, kernel.n4, oldDns) && RootRules.clean(kernel.v6, kernel.n6, oldDns)
        if (!clean && _status.value == FirewallStatus.ONLINE) _status.value = FirewallStatus.LOADING(0.5f)
        while (!clean && attempt < ATTEMPTS) {
            if (attempt > 0) delay(RETRY_DELAY_MS shl attempt)
            attempt++
            RootRules.removal(kernel.v4, kernel.n4, oldDns)?.let { restore("iptables-restore", it) }
            RootRules.removal(kernel.v6, kernel.n6, oldDns)?.let { restore("ip6tables-restore", it) }
            kernel = read() ?: break
            clean = RootRules.clean(kernel.v4, kernel.n4, oldDns) && RootRules.clean(kernel.v6, kernel.n6, oldDns)
        }
        stopWatching()
        // After the rules: a hosts error must not keep them in
        tearDown()
        // The watcher goes before its marker; while it still runs, the next request tries again
        if (clean && rootWatch.disarm()) saveInstalled(false, boot)
        if (clean) {
            publish(FirewallStatus.OFFLINE, null)
            Logger.info("RootFirewall: why=$why off writes=$attempt ms=${SystemClock.elapsedRealtime() - startedAt}")
        } else {
            publish(if (RootRules.hasRules(kernel.v4)) FirewallStatus.ONLINE else FirewallStatus.OFFLINE, R.string.home_root_stop_failed)
            Logger.warn("RootFirewall: why=$why rules not removed after $attempt tries")
        }
    }

    // su refused or gone: the kernel can't be read, so the shield keeps what it showed
    private fun failRoot(on: Boolean, start: Boolean, why: String) {
        val access = RootShell.access.value
        Logger.warn("RootFirewall: why=$why on=$on root $access")
        _message.value = access.message() ?: R.string.home_root_apply_failed
        if (on && start) context.postRootNotification(context.getString(R.string.root_not_started))
        if (_status.value is FirewallStatus.LOADING) _status.value = FirewallStatus.OFFLINE
    }

    private class Kernel(val users: List<Int>, val v4: Table, val v6: Table, val n4: Table, val n6: Table)

    // One root call; iptables-save takes no lock, so it never waits for netd
    private suspend fun read(): Kernel? {
        val result = RootShell.run(
            "echo @users; ls /data/system/users; echo @v4; /system/bin/iptables-save -t filter; " +
                "echo @v6; /system/bin/ip6tables-save -t filter; echo @n4; /system/bin/iptables-save -t nat 2>/dev/null; " +
                "echo @n6; /system/bin/ip6tables-save -t nat 2>/dev/null; true"
        )
        if (RootShell.access.value != RootAccess.GRANTED || !result.isSuccess) return null
        val sections = HashMap<String, StringBuilder>()
        var current: StringBuilder? = null
        for (line in result.stdout().lines()) {
            if (line.startsWith("@")) {
                current = StringBuilder().also { sections[line.trim()] = it }
            } else {
                current?.append(line)?.append('\n')
            }
        }
        val users = sections["@users"]?.lines()?.mapNotNull { it.trim().toIntOrNull() }?.sorted().orEmpty()
        return Kernel(
            users = users.ifEmpty { listOf(Process.myUid() / 100000) },
            v4 = Table(sections["@v4"]?.toString().orEmpty()),
            v6 = Table(sections["@v6"]?.toString().orEmpty()),
            n4 = Table(sections["@n4"]?.toString().orEmpty()),
            n6 = Table(sections["@n6"]?.toString().orEmpty())
        )
    }

    // One table replace per family
    private suspend fun restore(tool: String, payload: String) {
        val result = RootShell.run("/system/bin/$tool --noflush -w <<'ATHENA_RULES'\n${payload}ATHENA_RULES", RESTORE_TIMEOUT_S)
        if (!result.isSuccess) Logger.warn("RootFirewall: $tool exit ${result.exitCode}: ${result.stderr().take(400)}")
    }

    private suspend fun buildPlan(settings: Settings, users: List<Int>): RootRulePlan? {
        val rows = applicationUseCases.getAccessRows.execute().fold(ifSuccess = { it }, ifFailure = { return null })
        val packages = try {
            context.packageManager.getInstalledApplications(PackageManager.MATCH_UNINSTALLED_PACKAGES)
        } catch (e: Exception) {
            Logger.error("RootFirewall: package list not readable: ${e.message}")
            null
        }
        return RootRulePlan.build(rows, packages, users, settings, Process.myUid(), Build.VERSION.SDK_INT)
    }

    // Changes made anywhere while the rules are on: toggles, notification buttons, default switches, restores, IPs,
    // networks and apps of other profiles
    private fun watch() {
        if (watchers != null) return
        networks.start()
        watchers = scope.launch(Dispatchers.IO) {
            launch {
                applicationUseCases.observeAccessRows.execute().distinctUntilChanged().drop(1).collect { request("rules", RULES_DELAY_MS) }
            }
            launch {
                networkFilterUseCases.getIps.execute().fold(
                    ifSuccess = { ips -> ips.distinctUntilChanged().drop(1).collect { request("ips", RULES_DELAY_MS) } },
                    ifFailure = { Logger.error("RootFirewall: IP list not observed: ${it.message}") }
                )
            }
        }
        try {
            context.getSystemService(LauncherApps::class.java)?.registerCallback(profileCallback, Handler(Looper.getMainLooper()))
        } catch (e: RuntimeException) {
            Logger.error("RootFirewall: profile callback not registered: ${e.message}")
        }
    }

    private fun stopWatching() {
        val job = watchers ?: return
        watchers = null
        job.cancel()
        networks.stop()
        try {
            context.getSystemService(LauncherApps::class.java)?.unregisterCallback(profileCallback)
        } catch (e: RuntimeException) {
            Logger.error("RootFirewall: profile callback not unregistered: ${e.message}")
        }
    }

    // Copies of apps in a work profile, clone or private space follow their app
    private val profileCallback = object : LauncherApps.Callback() {
        override fun onPackageAdded(packageName: String, user: UserHandle) = onProfilePackage(user)
        override fun onPackageRemoved(packageName: String, user: UserHandle) = onProfilePackage(user)
        override fun onPackageChanged(packageName: String, user: UserHandle) {}
        override fun onPackagesAvailable(packageNames: Array<out String>, user: UserHandle, replacing: Boolean) {}
        override fun onPackagesUnavailable(packageNames: Array<out String>, user: UserHandle, replacing: Boolean) {}
    }

    private fun onProfilePackage(user: UserHandle) {
        if (user != Process.myUserHandle()) request("profile", RULES_DELAY_MS)
    }

    private suspend fun syncLogs(settings: Settings) {
        if (settings.logs && !logging) {
            val apps = applicationUseCases.getApplications.execute().fold(ifSuccess = { it }, ifFailure = { emptyList() })
            networkLogger.start(apps, bypassSettings = true)
            logging = true
        } else if (!settings.logs && logging) {
            networkLogger.stop()
            logging = false
        }
    }

    private suspend fun tearDown() {
        running = false
        logging = false
        try {
            networkLogger.stop()
        } catch (e: Exception) {
            Logger.error("Failed to stop nflog: ${e.message}", e)
        }
        if (RootShell.access.value != RootAccess.GRANTED) return
        // Also the rule an earlier process left
        val filterRemoved = try {
            dnsFilter.stop()
        } catch (e: Exception) {
            Logger.error("Failed to stop the DNS filter: ${e.message}", e)
            false
        }
        val removed = try {
            hostsManager.remove()
        } catch (e: Exception) {
            Logger.error("Failed to remove the hosts file: ${e.message}", e)
            false
        }
        if (!removed || !filterRemoved) context.postRootNotification(context.getString(R.string.root_cleanup_failed))
    }

    private suspend fun saveInstalled(installed: Boolean, boot: String) {
        preferencesUseCases.updateSettings.execute { it.copy(rootRulesInstalled = installed, rootBootId = boot) }.fold(
            ifSuccess = {},
            ifFailure = { Logger.error("Failed to save the root rules state: ${it.message}") }
        )
    }

    // Rules don't survive a reboot: the boot they were applied in tells whether they can still be there
    private fun bootId(): String =
        android.provider.Settings.Global.getInt(context.contentResolver, android.provider.Settings.Global.BOOT_COUNT, -1)
            .takeIf { it >= 0 }?.toString() ?: ""

    private fun publish(status: FirewallStatus, message: Int?) {
        _message.value = message
        _status.value = status
    }

    private companion object {
        const val RULES_DELAY_MS = 300L
        const val NETWORK_DELAY_MS = 1000L
        const val RETRY_DELAY_MS = 250L
        const val ATTEMPTS = 3
        const val RESTORE_TIMEOUT_S = 60L
        val ASK_ALWAYS_ON = setOf("start", "attach", "check", "retry")
        val QUIET = setOf("rules", "ips", "network", "profile", "check", "settings", "logs")
    }
}
