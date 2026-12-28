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

package com.kin.athena.service.utils.receiver

import android.content.Context
import android.os.Build
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ListenableWorker
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.kin.athena.BuildConfig
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.constants.AppConstants
import com.kin.athena.data.service.ConnectionStateManager
import com.kin.athena.di.firewall.RulesModule
import com.kin.athena.domain.model.Log
import com.kin.athena.domain.usecase.log.LogUseCases
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import com.kin.athena.presentation.config
import com.kin.athena.presentation.screens.settings.subSettings.dns.AutoUpdateManager
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.BlocklistParser
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.BlocklistRule
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.FileHelper
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.HostFile
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.HostState
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabase
import com.kin.athena.presentation.screens.settings.subSettings.dns.hosts.RuleDatabaseUpdateWorker
import com.kin.athena.service.firewall.handler.RuleHandler
import com.kin.athena.service.firewall.model.FirewallResult
import com.kin.athena.service.firewall.utils.FirewallStatus
import com.kin.athena.service.utils.manager.FirewallManager
import com.kin.athena.service.utils.manager.FirewallMode
import com.kin.athena.service.utils.manager.StartSource
import com.kin.athena.service.utils.manager.VpnManager
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.Reader
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Debug builds only. What the ad-blocking test on real phones sets and reads over adb, see [TestControlReceiver]:
 * - SET: which built-in lists are on, DNS blocking, the VPN (restarted, so no DNS cache carries over). Logs on,
 *   auto-update off and the lists frozen. Runs in the background; STATUS says when it is ready.
 * - STATUS: one JSON object, also written to files/test/status.json.
 * - MARK, CLEAR_LOG, EXPORT_LOG: the DNS log, which is the Room log that LogRule writes while Settings.logs is on,
 *   with run markers, exported as JSON lines or CSV to files/test/ (read with `run-as`). A name blocked because the
 *   answer pointed at a blocked name (CNAME uncloaking) has by "cname" and the name in "cname".
 */
@Singleton
class TestControl @Inject constructor(
    @ApplicationContext private val context: Context,
    private val firewallManager: FirewallManager,
    private val preferencesUseCases: PreferencesUseCases,
    private val logUseCases: LogUseCases,
    private val ruleDatabase: RuleDatabase,
    private val ruleHandler: RuleHandler,
    private val connectionStateManager: ConnectionStateManager,
    @RulesModule.ApplicationScope private val scope: CoroutineScope,
) {
    private class SetFailed(message: String) : Exception(message)

    private val dir = File(context.filesDir, "test")

    // SETs run one after the other; STATUS is not ready while one is queued or running
    private val pendingSets = AtomicInteger(0)
    private var setJob: Job? = null
    @Volatile
    private var step = ""

    // The rules of the last SET are loaded in this process. False after a process restart until they are loaded again.
    @Volatile
    private var loadedInProcess = false
    private var reloadJob: Job? = null

    private var exportJob: Deferred<JSONObject>? = null
    @Volatile
    private var exportState: JSONObject? = null

    private val packages = HashMap<Int, String>()

    fun set(lists: String?, dnsBlocking: Boolean, vpn: Boolean, restart: Boolean, download: Boolean): JSONObject {
        if (lists == null) return failure("lists is required: none, or keys from ${LISTS.keys.joinToString(", ")}")
        val keys = lists.split(',').map { it.trim().lowercase() }.filter { it.isNotEmpty() && it != "none" }.distinct()
        keys.firstOrNull { it !in LISTS }?.let {
            return failure("unknown list key $it, known: none, ${LISTS.keys.joinToString(", ")}")
        }
        Logger.debug { "[Test] SET lists=$keys dns=$dnsBlocking vpn=$vpn restart=$restart download=$download" }
        pendingSets.incrementAndGet()
        synchronized(this) {
            val previous = setJob
            setJob = scope.launch(Dispatchers.IO) {
                try {
                    previous?.join()
                    runSet(keys, dnsBlocking, vpn, restart, download)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Logger.error("Test SET failed: ${e.message}", e)
                    writeState(JSONObject().put("state", "failed").put("error", "${e.javaClass.simpleName}: ${e.message}"))
                } finally {
                    pendingSets.decrementAndGet()
                }
            }
        }
        return JSONObject().put("ok", true).put("state", "accepted").put("lists", JSONArray(keys))
            .put("dns", dnsBlocking).put("vpn", vpn)
    }

    private suspend fun runSet(keys: List<String>, dnsBlocking: Boolean, vpn: Boolean, restart: Boolean, download: Boolean) {
        val wanted = JSONObject().put("lists", JSONArray(keys)).put("dns", dnsBlocking).put("vpn", vpn)
            .put("startedAt", System.currentTimeMillis())
        writeState(JSONObject(wanted.toString()).put("state", "running"))
        loadedInProcess = false
        val urls = keys.flatMap { LISTS.getValue(it) }.distinct()
        val error = try {
            applySet(urls, dnsBlocking, vpn, restart, download)
            null
        } catch (e: CancellationException) {
            throw e
        } catch (e: SetFailed) {
            e.message
        } catch (e: Exception) {
            Logger.error("Test SET failed: ${e.message}", e)
            "${e.javaClass.simpleName}: ${e.message}"
        }
        val hashes = JSONObject()
        for (url in urls) listFile(url)?.takeIf { it.isFile }?.let { file -> hashes.put(url, sha256(file)) }
        wanted.put("state", if (error == null) "done" else "failed").put("doneAt", System.currentTimeMillis())
            .put("sha256", hashes)
        if (error != null) wanted.put("error", error)
        writeState(wanted)
        loadedInProcess = error == null
        Logger.debug { "[Test] SET ${if (error == null) "done" else "failed: $error"} after step=$step" }
        step = ""
    }

    private suspend fun applySet(urls: List<String>, dnsBlocking: Boolean, vpn: Boolean, restart: Boolean, download: Boolean) {
        step = "settings"
        val settings = preferencesUseCases.loadSettings.execute().fold(
            ifSuccess = { it },
            ifFailure = { throw SetFailed("settings not readable: $it") }
        )
        if (settings.useRootMode == true || settings.useShizukuMode == true) {
            throw SetFailed("DNS blocking needs VPN mode, but root or Shizuku mode is on")
        }
        enableLogs()
        freezeLists()

        step = "lists"
        val missing = applyLists(urls, download)
        if (missing.isNotEmpty()) {
            step = "download"
            downloadLists(missing)
        }

        // Returns once the rules of the saved lists are loaded (at once when they did not change)
        step = "loading"
        firewallManager.updateDomains()

        step = "vpn"
        val running = firewallManager.vpnStartedBy() != null
        if (running && (!vpn || restart)) {
            firewallManager.stopFirewall()
            awaitVpn(running = false)
        }
        if (vpn && firewallManager.vpnStartedBy() == null) {
            if (firewallManager.isOtherVpnActive()) throw SetFailed("another VPN is active")
            if (!VpnManager.permissionChecker(context)) {
                throw SetFailed("no VPN consent: start the VPN once in the app, or appops set ${context.packageName} ACTIVATE_VPN allow")
            }
            firewallManager.setFirewallMode(FirewallMode.VPN)
            if (!firewallManager.startFirewall(StartSource.USER)) throw SetFailed("Android refused the VPN start")
            awaitVpn(running = true)
        }
        firewallManager.setDnsBlocking(dnsBlocking)
    }

    private suspend fun awaitVpn(running: Boolean) {
        val done = withTimeoutOrNull(VPN_TIMEOUT_MS) {
            while (isVpnUp() != running) delay(POLL_MS)
            true
        }
        if (done == null) throw SetFailed("the VPN did not ${if (running) "start" else "stop"} in ${VPN_TIMEOUT_MS / 1000} s")
    }

    private fun isVpnUp(): Boolean =
        firewallManager.vpnStartedBy() != null && firewallManager.rulesLoaded.value.name() == FirewallStatus.ONLINE.name()

    /** Saves exactly [urls] as the built-in lists, as the DNS screen does. Returns the ones that must be downloaded. */
    private fun applyLists(urls: List<String>, download: Boolean): List<String> {
        for (url in config.hosts.items.map { it.data }.distinct()) {
            if (url in BUILT_IN) config.removeURL(url)
        }
        for (url in urls) config.addURL(url, url, HostState.DENY)
        config.save()
        // The DNS screen shows a switch as on when its lists are here
        RuleDatabaseUpdateWorker.doneNames.value = config.hosts.items.map { it.data }.toMutableList()
        return urls.filter { download || listFile(it)?.isFile != true }
    }

    private suspend fun downloadLists(urls: List<String>) {
        val errorsBefore = RuleDatabaseUpdateWorker.lastErrors
        val id = RuleDatabaseUpdateWorker.enqueueListUpdate(context, urls.toTypedArray())
        val info = withTimeoutOrNull(DOWNLOAD_TIMEOUT_MS) {
            WorkManager.getInstance(context).getWorkInfoByIdFlow(id).first { it == null || it.state.isFinished }
        }
        if (info == null) throw SetFailed("the list download did not finish in ${DOWNLOAD_TIMEOUT_MS / 1000} s")
        val errors = RuleDatabaseUpdateWorker.lastErrors.takeIf { it !== errorsBefore }.orEmpty()
            .filter { error -> urls.any { error.startsWith(it) } }
            .map { it.replace('\n', ' ') }
        val missing = urls.filter { listFile(it)?.isFile != true }.map { "$it: not downloaded" }
        if (errors.isNotEmpty() || missing.isNotEmpty()) throw SetFailed((errors + missing).joinToString("; "))
    }

    private suspend fun enableLogs() {
        preferencesUseCases.updateSettings.execute { it.copy(logs = true, autoUpdateEnabled = false) }.fold(
            ifSuccess = {},
            ifFailure = { throw SetFailed("settings not saved: $it") }
        )
        firewallManager.updateLogs(true)
    }

    /**
     * The auto-update's first run downloads the lists at once. A placeholder in its place that runs in ten years keeps
     * the lists as SET left them. With the auto-update off in Settings, App.onCreate removes it and nothing is queued.
     */
    private fun freezeLists() {
        AutoUpdateManager.cancelAutoUpdate(context)
        val request = PeriodicWorkRequestBuilder<FrozenListsWorker>(FROZEN_DAYS, TimeUnit.DAYS)
            .setInitialDelay(FROZEN_DAYS, TimeUnit.DAYS)
            .addTag(AUTO_UPDATE_WORK)
            .build()
        WorkManager.getInstance(context)
            .enqueueUniquePeriodicWork(AUTO_UPDATE_WORK, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, request)
    }

    private suspend fun isFrozen(): Boolean {
        val queued = WorkManager.getInstance(context).getWorkInfosForUniqueWorkFlow(AUTO_UPDATE_WORK).first()
            .filter { !it.state.isFinished }
        if (queued.isEmpty()) {
            return preferencesUseCases.loadSettings.execute().fold(ifSuccess = { !it.autoUpdateEnabled }, ifFailure = { false })
        }
        return queued.size == 1 && FrozenListsWorker::class.java.name in queued[0].tags
    }

    private suspend fun isListUpdateRunning(): Boolean =
        WorkManager.getInstance(context).getWorkInfosForUniqueWorkFlow(LIST_UPDATE_WORK).first().any { !it.state.isFinished }

    suspend fun status(): JSONObject {
        val state = readState()
        val settings = preferencesUseCases.loadSettings.execute().fold(ifSuccess = { it }, ifFailure = { null })
        val setting = pendingSets.get() > 0
        val done = !setting && state?.optString("state") == "done"
        val wantedVpn = state?.optBoolean("vpn", true) ?: true
        val wantedDns = state?.optBoolean("dns", true) ?: true
        val running = firewallManager.vpnStartedBy() != null

        // A process restart since the SET: DNS blocking is on again, the rules load again, App may have queued an update
        if (done) {
            if (!loadedInProcess) reloadRules()
            if (wantedVpn && running && firewallManager.isDnsBlockingEnabled() != wantedDns) {
                Logger.debug { "[Test] DNS blocking set to $wantedDns again" }
                firewallManager.setDnsBlocking(wantedDns)
            }
            if (!isFrozen()) freezeLists()
        }

        val items = config.hosts.items.toList()
        val lists = JSONArray()
        for (item in items) {
            val file = listFile(item.data)
            val entry = JSONObject().put("key", keyOf(item.data)).put("url", item.data).put("state", item.state.name)
                .put("file", file?.isFile == true)
            if (file != null && file.isFile) {
                entry.put("bytes", file.length()).put("mtime", file.lastModified()).put("sha256", sha256(file))
                FileHelper.readItemRuleCount(file)?.let { entry.put("rules", it) }
            }
            lists.put(entry)
        }
        val on = LISTS.filter { (_, urls) -> urls.all { url -> items.any { it.data == url && it.state == HostState.DENY } } }.keys.toList()
        val custom = items.count { it.state == HostState.DENY && it.data !in BUILT_IN }
        val dnsBlocking = firewallManager.isDnsBlockingEnabled()
        val status = firewallManager.rulesLoaded.value.name()
        val frozen = isFrozen()
        val updating = isListUpdateRunning()

        val notReady = ArrayList<String>()
        when {
            setting -> notReady += "set running${if (step.isNotEmpty()) ": $step" else ""}"
            state == null -> notReady += "no SET yet"
            state.optString("state") == "failed" -> notReady += "set failed: ${state.optString("error")}"
            state.optString("state") != "done" -> notReady += "set did not finish"
        }
        if (state != null && !setting) {
            val wantedKeys = state.optJSONArray("lists").toStrings()
            if (on.sorted() != wantedKeys.sorted()) notReady += "lists on $on, wanted $wantedKeys"
            val hashes = state.optJSONObject("sha256")
            for (url in wantedKeys.flatMap { LISTS[it].orEmpty() }) {
                val file = listFile(url)
                if (file == null || !file.isFile) notReady += "${keyOf(url)} not downloaded"
                else if (hashes != null && hashes.optString(url) != sha256(file)) notReady += "${keyOf(url)} changed since SET"
            }
            if (wantedVpn) {
                if (!running) notReady += "vpn not running"
                else if (status != FirewallStatus.ONLINE.name()) notReady += "vpn $status"
                if (dnsBlocking != wantedDns) notReady += "dns blocking $dnsBlocking"
            } else if (running) {
                notReady += "vpn running"
            }
            if (done && !loadedInProcess) notReady += "rules loading"
        }
        if (custom > 0) notReady += "$custom custom lists on"
        if (updating) notReady += "list update running"
        if (settings?.logs != true) notReady += "logs off"
        if (!frozen) notReady += "auto-update not frozen"

        val answer = JSONObject()
            .put("ok", true)
            .put("time", System.currentTimeMillis())
            .put("ready", notReady.isEmpty())
            .put("notReady", JSONArray(notReady.distinct()))
            .put("package", context.packageName)
            .put("version", BuildConfig.VERSION_NAME)
            .put("versionCode", BuildConfig.VERSION_CODE)
            .put("sdk", Build.VERSION.SDK_INT)
            .put("mode", when {
                settings?.useRootMode == true -> "root"
                settings?.useShizukuMode == true -> "shizuku"
                else -> "vpn"
            })
            .put("vpn", JSONObject()
                .put("running", running)
                .put("startedBy", firewallManager.vpnStartedBy()?.tag ?: JSONObject.NULL)
                .put("status", status)
                .put("consent", VpnManager.permissionChecker(context)))
            .put("dnsBlocking", dnsBlocking)
            .put("logs", settings?.logs ?: JSONObject.NULL)
            .put("autoUpdate", settings?.autoUpdateEnabled ?: JSONObject.NULL)
            .put("listsFrozen", frozen)
            .put("listUpdateRunning", updating)
            .put("privateDns", connectionStateManager.privateDnsServerName ?: JSONObject.NULL)
            .put("on", JSONArray(on))
            .put("lists", lists)
            .put("rules", JSONObject().put("blocked", ruleDatabase.blockedCount.value))
            .put("set", (state?.let { JSONObject(it.toString()) } ?: JSONObject()).put("pending", pendingSets.get()).put("step", step))
            .put("export", exportState ?: JSONObject.NULL)
        writeFile("status.json", answer.toString())
        return answer
    }

    private fun reloadRules() {
        synchronized(this) {
            if (reloadJob?.isActive == true) return
            reloadJob = scope.launch(Dispatchers.IO) {
                try {
                    firewallManager.updateDomains()
                    if (pendingSets.get() == 0) loadedInProcess = true
                    Logger.debug { "[Test] Rules loaded again after a process restart" }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Logger.error("Test control: rules not loaded: ${e.message}", e)
                }
            }
        }
    }

    fun mark(text: String): JSONObject {
        val time = System.currentTimeMillis()
        synchronized(this) {
            dir.mkdirs()
            File(dir, MARKS_FILE).appendText(JSONObject().put("t", time).put("type", "mark").put("text", text).toString() + "\n")
        }
        Logger.debug { "[Test] Mark $text" }
        return JSONObject().put("ok", true).put("t", time)
    }

    suspend fun clearLog(): JSONObject {
        enableLogs()
        logUseCases.deleteLogs.execute().fold(
            ifSuccess = {},
            ifFailure = { return failure("log not deleted: $it") }
        )
        val time = System.currentTimeMillis()
        synchronized(this) {
            File(dir, MARKS_FILE).delete()
            // Rows written after the delete for packets from before it are left out of the export
            writeFile(CLEARED_FILE, time.toString())
        }
        Logger.debug { "[Test] Log cleared" }
        return JSONObject().put("ok", true).put("t", time)
    }

    /** Waits a few seconds for the export; a longer one goes on, and STATUS shows when it is done. */
    suspend fun exportLog(name: String, csv: Boolean, all: Boolean, match: Boolean): JSONObject {
        if (!NAME.matches(name)) return failure("name must be 1-64 of A-Z a-z 0-9 . _ -")
        val job = synchronized(this) {
            if (exportJob?.isActive == true) return failure("an export is running")
            val file = "$name.${if (csv) "csv" else "jsonl"}"
            exportState = JSONObject().put("name", name).put("file", "files/test/$file").put("state", "running")
            scope.async(Dispatchers.IO) {
                val answer = try {
                    export(file, csv, all, match)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Logger.error("Test export failed: ${e.message}", e)
                    failure("${e.javaClass.simpleName}: ${e.message}").put("name", name).put("state", "failed")
                }
                exportState = JSONObject(answer.toString()).put("name", name)
                answer
            }.also { exportJob = it }
        }
        return withTimeoutOrNull(EXPORT_WAIT_MS) { job.await() } ?: JSONObject(exportState.toString()).put("ok", true)
    }

    private suspend fun export(file: String, csv: Boolean, all: Boolean, match: Boolean): JSONObject {
        val startedAt = System.currentTimeMillis()
        val since = readFile(CLEARED_FILE)?.trim()?.toLongOrNull() ?: 0L
        val logs = logUseCases.getLogs.execute().fold(
            ifSuccess = { it?.first().orEmpty() },
            ifFailure = { throw IOException("log not readable: $it") }
        )
        val rows = logs.filter { it.time >= since && (all || it.isDns()) }.sortedBy { it.time }
        val marks = readMarks().filter { it.optLong("t") >= since }
        // Blocked answers by name, matched to their log rows by uid and time
        val answerBlocks = ruleHandler.recentAnswerBlocks().groupBy { it.name }
        val matcher = if (match) ListMatcher(rows.filter { it.isDns() }.map { it.destinationAddress!!.normalized() }.toSet()) else null
        matcher?.scanLists()

        val out = File(dir, file)
        val temp = File(dir, "$file.tmp")
        dir.mkdirs()
        var dns = 0
        var blocked = 0
        temp.bufferedWriter().use { writer ->
            if (csv) writer.write("t,type,uid,pkg,name,dst,port,verdict,by,lists,shadow,text\n")
            var m = 0
            fun writeMark(mark: JSONObject) {
                if (csv) {
                    writer.write("${mark.optLong("t")},mark,,,,,,,,,,${csvField(mark.optString("text"))}\n")
                } else {
                    writer.write(mark.toString() + "\n")
                }
            }
            for (log in rows) {
                while (m < marks.size && marks[m].optLong("t") <= log.time) writeMark(marks[m++])
                val isDns = log.isDns()
                val name = if (isDns) log.destinationAddress!!.normalized() else log.destinationAddress.orEmpty()
                val verdict = when (log.packetStatus) {
                    FirewallResult.DNS_BLOCKED -> "blocked"
                    FirewallResult.DROP -> "dropped"
                    FirewallResult.ACCEPT -> "allowed"
                }
                val cname = if (isDns && log.packetStatus == FirewallResult.DNS_BLOCKED) {
                    answerBlocks[name]?.firstOrNull { it.uid == log.packageID && Math.abs(it.time - log.time) < ANSWER_MATCH_MS }?.target
                } else null
                val found = if (isDns) matcher?.matches(name) else null
                val inLists = found?.first.orEmpty()
                val shadow = found?.second.orEmpty()
                val by = when (log.packetStatus) {
                    FirewallResult.DNS_BLOCKED -> when {
                        cname != null -> "cname"
                        inLists.isNotEmpty() -> "list"
                        matcher == null -> ""
                        else -> "other"
                    }
                    FirewallResult.DROP -> "rule"
                    FirewallResult.ACCEPT -> ""
                }
                if (isDns) dns++
                if (log.packetStatus == FirewallResult.DNS_BLOCKED) blocked++
                val type = if (isDns) "dns" else "flow"
                if (csv) {
                    writer.write(
                        "${log.time},$type,${log.packageID},${csvField(packageOf(log.packageID))},${csvField(name)}," +
                            "${log.destinationIP},${log.destinationPort},$verdict,$by,${csvField(inLists.joinToString(";"))}," +
                            "${csvField(shadow.joinToString(";"))},${csvField(cname?.let { "cname $it" }.orEmpty())}\n"
                    )
                } else {
                    val row = JSONObject().put("t", log.time).put("type", type).put("uid", log.packageID)
                        .put("pkg", packageOf(log.packageID)).put("name", name).put("dst", log.destinationIP)
                    if (!isDns) row.put("proto", log.protocol).put("port", log.destinationPort)
                    row.put("verdict", verdict).put("by", by)
                    if (cname != null) row.put("cname", cname)
                    if (matcher != null && isDns) row.put("lists", JSONArray(inLists)).put("shadow", JSONArray(shadow))
                    writer.write(row.toString() + "\n")
                }
            }
            while (m < marks.size) writeMark(marks[m++])
        }
        if (!temp.renameTo(out)) throw IOException("cannot write $file")
        Logger.debug { "[Test] Exported ${rows.size} rows and ${marks.size} marks to $file in ${System.currentTimeMillis() - startedAt} ms" }
        return JSONObject().put("ok", true).put("state", "done").put("file", "files/test/$file")
            .put("rows", rows.size).put("dns", dns).put("blocked", blocked).put("marks", marks.size)
            .put("since", since).put("ms", System.currentTimeMillis() - startedAt)
    }

    /**
     * The entries of the downloaded lists that cover each name: the name itself in a list of single names, or the name
     * or a parent in a list of "||x^" / "*.x" / dnsmasq entries. Allow rules and patterns are not looked at, so it says
     * which lists have the name, not why it was blocked. [matches] gives the enabled lists, then the others downloaded.
     */
    private inner class ListMatcher(private val names: Set<String>) {
        private val suffixes: Set<String> = names.flatMap { parents(it) }.toSet()
        private val exact = HashMap<String, MutableSet<String>>()
        private val withSubdomains = HashMap<String, MutableSet<String>>()
        private val enabled = HashSet<String>()

        fun scanLists() {
            val items = config.hosts.items.toList()
            val scanned = HashSet<String>()
            for (item in items) {
                if (item.state != HostState.DENY || !scanned.add(item.data)) continue
                val key = keyOf(item.data)
                enabled += key
                try {
                    FileHelper.openItemFile(item)?.let { scan(key, it) }
                } catch (e: IOException) {
                    Logger.debug(e) { "[Test] Cannot read ${item.data}" }
                }
            }
            for (url in LISTS.values.flatten()) {
                if (!scanned.add(url)) continue
                val file = listFile(url)?.takeIf { it.isFile } ?: continue
                file.reader().let { scan(keyOf(url), it) }
            }
        }

        private fun scan(key: String, reader: Reader) {
            BufferedReader(reader, 65536).use { lines ->
                var line = lines.readLine()
                while (line != null) {
                    BlocklistParser.forEachRule(line) { rule ->
                        when (rule) {
                            is BlocklistRule.PlainDomain -> if (rule.domain in names) exact.getOrPut(rule.domain) { HashSet() } += key
                            is BlocklistRule.SuffixDomain -> if (rule.domain in suffixes) withSubdomains.getOrPut(rule.domain) { HashSet() } += key
                            else -> {}
                        }
                    }
                    line = lines.readLine()
                }
            }
        }

        fun matches(name: String): Pair<List<String>, List<String>> {
            val found = LinkedHashSet<String>()
            exact[name]?.forEach { found += "$it:$name" }
            for (parent in parents(name)) withSubdomains[parent]?.forEach { found += "$it:*.$parent" }
            val (on, off) = found.partition { it.substringBefore(':') in enabled }
            return on to off
        }

        // The name and its parents, without the last label alone, as RuleDatabase matches them
        private fun parents(name: String): List<String> {
            val result = arrayListOf(name)
            var start = name.indexOf('.') + 1
            while (start > 0 && name.indexOf('.', start) != -1) {
                result += name.substring(start)
                start = name.indexOf('.', start) + 1
            }
            return result
        }
    }

    private fun packageOf(uid: Int): String = synchronized(packages) {
        packages.getOrPut(uid) {
            val pm = context.packageManager
            pm.getPackagesForUid(uid)?.sorted()?.joinToString("|") ?: pm.getNameForUid(uid) ?: ""
        }
    }

    private fun readMarks(): List<JSONObject> = synchronized(this) {
        readFile(MARKS_FILE)?.lineSequence()?.filter { it.isNotBlank() }?.mapNotNull {
            try {
                JSONObject(it)
            } catch (e: Exception) {
                null
            }
        }?.toList().orEmpty()
    }

    private fun readState(): JSONObject? = readFile(STATE_FILE)?.let {
        try {
            JSONObject(it)
        } catch (e: Exception) {
            null
        }
    }

    private fun writeState(state: JSONObject) = writeFile(STATE_FILE, state.toString())

    private fun readFile(name: String): String? = File(dir, name).takeIf { it.isFile }?.readText()

    private fun writeFile(name: String, text: String) = synchronized(this) {
        dir.mkdirs()
        val temp = File(dir, "$name.tmp")
        temp.writeText(text)
        if (!temp.renameTo(File(dir, name))) Logger.warn("Test control: cannot write $name")
    }

    private fun sha256(file: File): String {
        FileHelper.readItemHash(file)?.let { return it }
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(65536)
            var read = input.read(buffer)
            while (read != -1) {
                digest.update(buffer, 0, read)
                read = input.read(buffer)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    companion object {
        /** The built-in switches by key, as the DNS screen turns them on */
        val LISTS: Map<String, List<String>> = linkedMapOf(
            "ad" to AppConstants.DnsBlockLists.AD_PROTECTION,
            "extreme" to AppConstants.DnsBlockLists.ADS_EXTREME,
            "malware" to AppConstants.DnsBlockLists.MALWARE_PROTECTION,
            "privacy" to AppConstants.DnsBlockLists.PRIVACY_PROTECTION,
            "gambling" to AppConstants.DnsBlockLists.GAMBLING_PROTECTION,
            "adult" to AppConstants.DnsBlockLists.ADULT_PROTECTION,
            "social" to AppConstants.DnsBlockLists.SOCIAL_PROTECTION,
        )

        // Every URL a built-in switch has or had, which SET turns off when its key is not asked for
        private val BUILT_IN: Set<String> = LISTS.values.flatten().toSet() + AppConstants.DnsBlockLists.SOURCES.values + setOf(
            AppConstants.DnsBlockLists.Legacy.MALWARE_PROTECTION,
            AppConstants.DnsBlockLists.Legacy.AD_PROTECTION,
            AppConstants.DnsBlockLists.Legacy.PRIVACY_PROTECTION,
            AppConstants.DnsBlockLists.Legacy.GAMBLING_PROTECTION,
            AppConstants.DnsBlockLists.Legacy.ADULT_PROTECTION,
            AppConstants.DnsBlockLists.Legacy.SOCIAL_PROTECTION,
            AppConstants.DnsBlockLists.Replaced.AD_PROTECTION,
            AppConstants.DnsBlockLists.Replaced.ADS_EXTREME,
        )

        // AutoUpdateManager's and RuleDatabaseUpdateWorker's unique work names
        private const val AUTO_UPDATE_WORK = "auto_update_blocklists"
        private const val LIST_UPDATE_WORK = "blocklist_update"
        private const val FROZEN_DAYS = 3650L

        private const val STATE_FILE = "state.json"
        private const val MARKS_FILE = "marks.jsonl"
        private const val CLEARED_FILE = "cleared"
        private val NAME = Regex("[A-Za-z0-9._-]{1,64}")

        private const val POLL_MS = 200L
        private const val VPN_TIMEOUT_MS = 30_000L
        private const val DOWNLOAD_TIMEOUT_MS = 600_000L
        // Under the 10 s a broadcast may take
        private const val EXPORT_WAIT_MS = 8_000L
        // A blocked answer and its log row are written in the same millisecond, the row a little later
        private const val ANSWER_MATCH_MS = 2_000L

        fun failure(message: String): JSONObject = JSONObject().put("ok", false).put("error", message)

        private fun keyOf(url: String): String =
            LISTS.entries.firstOrNull { url in it.value }?.key ?: if (url in BUILT_IN) "old" else "custom"

        private fun listFile(url: String): File? = FileHelper.getItemFile(HostFile(data = url))

        private fun Log.isDns(): Boolean = protocol == "UDP" && destinationPort == "53" && !destinationAddress.isNullOrEmpty()

        private fun String.normalized(): String = lowercase().trimEnd('.')

        private fun JSONArray?.toStrings(): List<String> =
            if (this == null) emptyList() else (0 until length()).map { getString(it) }

        private fun csvField(value: String): String =
            if (value.any { it == ',' || it == '"' || it == '\n' || it == '\r' }) "\"${value.replace("\"", "\"\"")}\"" else value
    }
}

/** Debug builds only: stands in for the blocklist auto-update while the test keeps the lists frozen. Does nothing. */
class FrozenListsWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): ListenableWorker.Result = ListenableWorker.Result.success()
}
