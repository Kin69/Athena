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

import com.kin.athena.domain.model.AccessRow
import com.kin.athena.service.firewall.utils.FirewallStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ShizukuFirewallControllerTest {

    private class FakeBackend(val chain: ChainSyncTest.FakeChain, users: IntArray, val onSync: () -> Unit = {}) : FirewallBackend {
        private val work = ChainSync({ chain }, { users }, { chain.dump() }, { false })
        var syncs = 0
        var dead = false

        override fun sync(denyAppIds: IntArray, releaseAppIds: IntArray, enableChain: Boolean): SyncResult {
            if (dead) throw ShizukuBackendException("DeadObjectException", dead = true)
            syncs++
            onSync()
            return work.sync(denyAppIds, releaseAppIds, enableChain)
        }

        override fun snapshot(appIds: IntArray, listAll: Boolean): ChainSnapshot {
            if (dead) throw ShizukuBackendException("DeadObjectException", dead = true)
            return work.snapshot(appIds, listAll)
        }

        override fun setChainEnabled(enabled: Boolean): String? = work.setChainEnabled(enabled)

        override fun executeCommand(command: String): String = ""
    }

    private class FakeLink(val newBackend: () -> FakeBackend?) : ShizukuLink {
        var alive = true
        var permission = true
        var backend: FakeBackend? = null
        var connects = 0
        lateinit var registered: ShizukuLink.Listener

        override fun isBinderAlive() = alive
        override fun serverVersion() = 13
        override fun hasPermission() = permission
        override fun requestPermission() {}

        override suspend fun connect(timeoutMs: Long): FirewallBackend? {
            connects++
            val created = newBackend()
            if (created == null) {
                delay(timeoutMs)
                return null
            }
            backend = created
            return created
        }

        override fun connected(): FirewallBackend? = backend

        override fun disconnect() {
            backend = null
        }

        override fun setListener(listener: ShizukuLink.Listener) {
            registered = listener
            if (alive) listener.onBinderReceived()
        }
    }

    private class FakeStore : ShizukuRuleStore {
        val rows = MutableStateFlow<List<AccessRow>>(emptyList())
        var uids: Map<String, Int>? = emptyMap()
        var state = StoredShizukuState(wanted = false, owned = null, chainFoundOff = false)

        override suspend fun accessRows(): List<AccessRow> = rows.value
        override fun observeAccessRows(): Flow<List<AccessRow>> = rows
        override fun packageUids(): Map<String, Int>? = uids
        override suspend fun loadState(): StoredShizukuState = state
        override suspend fun saveState(transform: (StoredShizukuState) -> StoredShizukuState): Boolean {
            state = transform(state)
            return true
        }
    }

    private class FakePlatform : ShizukuPlatform {
        var activeNow = false
        override fun setActive(active: Boolean) {
            activeNow = active
        }
    }

    private val chain = ChainSyncTest.FakeChain()
    private val store = FakeStore()
    private val platform = FakePlatform()
    private var backends = mutableListOf<FakeBackend>()
    private var bindWorks = true
    private val link = FakeLink {
        if (bindWorks) FakeBackend(chain, intArrayOf(0)) { ownedAtSync = store.state.owned }.also { backends += it } else null
    }
    private var ownedAtSync: Set<Int>? = null

    private fun TestScope.controller(sdk: Int = 35, watchdogMs: Long = 15_000L): ShizukuFirewallController {
        val dispatcher = StandardTestDispatcher(testScheduler)
        // Not backgroundScope: advanceUntilIdle does not run background work
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        return ShizukuFirewallController(
            link, store, platform, scope, dispatcher, sdk,
            ShizukuFirewallController.Timing(watchdogMs = watchdogMs, now = { testScheduler.currentTime })
        )
    }

    private fun rules(vararg blocked: String) {
        store.uids = mapOf("pa" to 10100, "pb" to 10101, "pu" to 10102, "pw" to 10103)
        store.rows.value = store.uids!!.keys.map { AccessRow(it, it !in blocked, it !in blocked) }
    }

    private fun syncs() = backends.sumOf { it.syncs }

    @Test
    fun `start applies the stored rules once and reads them back`() = runTest {
        rules("pb", "pw")
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertEquals(setOf(10101, 10103), chain.denied.toSet())
        assertTrue(chain.chainOn)
        assertEquals(1, syncs())
        assertTrue(c.state.value is ShizukuState.Enforced)
        assertEquals(FirewallStatus.ONLINE, c.state.value.toFirewallStatus())
        assertEquals(AppEnforcement.ENFORCED, c.appStatus.value["pb"]?.enforcement)
        assertTrue(platform.activeNow)
    }

    @Test
    fun `Athena's app ids are recorded before the write`() = runTest {
        rules("pb")
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertTrue(ownedAtSync!!.contains(10101))
        assertEquals(setOf(10101), store.state.owned)
    }

    @Test
    fun `a burst of rule changes is one apply`() = runTest {
        rules("pb")
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        for (blocked in listOf("pa", "pu", "pw", "pa", "pu")) {
            store.rows.value = store.rows.value.map { if (it.packageID == blocked) it.copy(internetAccess = !it.internetAccess) else it }
            advanceTimeBy(50)
        }
        advanceUntilIdle()
        assertEquals(2, syncs())
        assertEquals(setOf(10101, 10103), chain.denied.toSet())
    }

    @Test
    fun `wanted before the settings write lands still applies`() = runTest {
        rules("pb")
        store.state = store.state.copy(wanted = false)
        val c = controller()
        c.attach()
        advanceUntilIdle()
        assertEquals(ShizukuState.Off, c.state.value)
        c.setWanted(true)
        advanceUntilIdle()
        assertTrue(10101 in chain.denied)
    }

    @Test
    fun `settings wanting it apply when Shizuku comes up, without a start`() = runTest {
        rules("pb")
        store.state = store.state.copy(wanted = true, owned = emptySet())
        link.alive = false
        val c = controller()
        c.attach()
        advanceUntilIdle()
        assertEquals(ShizukuState.WaitingForShizuku, c.state.value)
        link.alive = true
        c.onBinderReceived()
        advanceUntilIdle()
        assertTrue(10101 in chain.denied)
        assertTrue(c.state.value is ShizukuState.Enforced)
    }

    @Test
    fun `Shizuku dying freezes the state, its return applies again`() = runTest {
        rules("pb")
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        link.alive = false
        c.onBinderDead()
        advanceUntilIdle()
        assertEquals(ShizukuState.Frozen, c.state.value)
        assertTrue(c.wanted.value)
        // A change while Shizuku is gone waits
        rules("pb", "pu")
        advanceUntilIdle()
        assertFalse(10102 in chain.denied)
        link.alive = true
        c.onBinderReceived()
        advanceUntilIdle()
        assertTrue(10102 in chain.denied)
        assertTrue(c.state.value is ShizukuState.Enforced)
    }

    @Test
    fun `an incomplete package list applies nothing`() = runTest {
        rules("pb")
        store.uids = null
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertEquals(0, syncs())
        assertTrue(chain.denied.isEmpty())
    }

    @Test
    fun `a bind that never connects fails visibly`() = runTest {
        rules("pb")
        bindWorks = false
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertEquals(ShizukuState.Failed(ShizukuState.FailReason.SERVICE_TIMEOUT, null), c.state.value)
        assertEquals(FirewallStatus.OFFLINE, c.state.value.toFirewallStatus())
    }

    @Test
    fun `a second start during a failing bind does not bind again`() = runTest {
        rules("pb")
        bindWorks = false
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceTimeBy(3_000)
        c.setWanted(true)
        advanceUntilIdle()
        assertEquals(1, link.connects)
        assertEquals(ShizukuState.Failed(ShizukuState.FailReason.SERVICE_TIMEOUT, null), c.state.value)
        // The status line's retry binds again
        c.requestReconcile("retry")
        advanceUntilIdle()
        assertEquals(2, link.connects)
    }

    @Test
    fun `a Shizuku that does not answer is shown before the bind gives up`() = runTest {
        rules("pb")
        bindWorks = false
        val c = controller(watchdogMs = 4_000L)
        c.attach()
        c.setWanted(true)
        advanceTimeBy(5_000)
        assertEquals(ShizukuState.Failed(ShizukuState.FailReason.NOT_RESPONDING, null), c.state.value)
        advanceUntilIdle()
        assertEquals(ShizukuState.Failed(ShizukuState.FailReason.SERVICE_TIMEOUT, null), c.state.value)
    }

    @Test
    fun `a dead user service is bound again and the apply retried once`() = runTest {
        rules("pb")
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        backends.last().dead = true
        rules("pb", "pu")
        advanceUntilIdle()
        assertEquals(2, link.connects)
        assertTrue(10102 in chain.denied)
        assertTrue(c.state.value is ShizukuState.Enforced)
    }

    @Test
    fun `stop releases only Athena's uids and keeps the chain on for another app's`() = runTest {
        rules("pb")
        chain.denied += 10999
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertTrue(10101 in chain.denied)
        c.setWanted(false)
        advanceUntilIdle()
        assertEquals(setOf(10999), chain.denied.toSet())
        assertTrue(chain.chainOn)
        assertEquals(ShizukuState.Off, c.state.value)
        assertEquals(emptySet<Int>(), store.state.owned)
        assertEquals(null, link.backend)
        assertFalse(platform.activeNow)
    }

    @Test
    fun `stop turns the chain off when nothing else is denied on it`() = runTest {
        rules("pb")
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        c.setWanted(false)
        advanceUntilIdle()
        assertTrue(chain.denied.isEmpty())
        assertFalse(chain.chainOn)
        assertEquals(ShizukuState.Off, c.state.value)
    }

    @Test
    fun `stop with no app blocked still turns the chain off`() = runTest {
        rules()
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertTrue(chain.chainOn)
        c.setWanted(false)
        advanceUntilIdle()
        assertFalse(chain.chainOn)
        assertEquals(ShizukuState.Off, c.state.value)
        assertEquals(null, link.backend)
    }

    @Test
    fun `stop while Shizuku is gone waits for it, then releases`() = runTest {
        rules("pb")
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        link.alive = false
        c.onBinderDead()
        c.setWanted(false)
        advanceUntilIdle()
        assertEquals(ShizukuState.ReleasePending(needsPermission = false), c.state.value)
        assertTrue(10101 in chain.denied)
        link.alive = true
        c.onBinderReceived()
        advanceUntilIdle()
        assertTrue(chain.denied.isEmpty())
        assertEquals(ShizukuState.Off, c.state.value)
    }

    @Test
    fun `a release that does not stick is a failed stop, not OFF`() = runTest {
        rules("pb")
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        chain.failUid = 10101
        c.setWanted(false)
        advanceUntilIdle()
        assertTrue(c.state.value is ShizukuState.StopFailed)
        assertEquals(setOf(10101), store.state.owned)
        chain.failUid = null
        c.requestReconcile("retry")
        advanceUntilIdle()
        assertEquals(ShizukuState.Off, c.state.value)
    }

    @Test
    fun `the first apply releases what older versions left on allowed apps`() = runTest {
        rules("pb")
        chain.denied += 10100
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertEquals(setOf(10101), chain.denied.toSet())
        // Not again: an allowed app denied later by another app keeps its bit
        chain.denied += 10100
        c.requestReconcile("rules")
        advanceUntilIdle()
        assertTrue(10100 in chain.denied)
    }

    @Test
    fun `a fresh install keeps another app's deny on an allowed app`() = runTest {
        rules("pb")
        store.state = store.state.copy(updated = false)
        chain.denied += 10100
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertEquals(setOf(10100, 10101), chain.denied.toSet())
        assertEquals(setOf(10101), store.state.owned)
    }

    @Test
    fun `the periodic check writes nothing while the kernel matches`() = runTest {
        rules("pb")
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        c.requestReconcile(ShizukuFirewallController.REASON_PERIODIC)
        advanceUntilIdle()
        assertEquals(1, syncs())
        // A system_server restart empties the map
        chain.denied.clear()
        chain.chainOn = false
        c.requestReconcile(ShizukuFirewallController.REASON_PERIODIC)
        advanceUntilIdle()
        assertEquals(2, syncs())
        assertTrue(10101 in chain.denied)
    }

    @Test
    fun `Android 12 is unsupported and binds nothing`() = runTest {
        rules("pb")
        val c = controller(sdk = 31)
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertEquals(ShizukuState.Unsupported(ShizukuState.Unsupported.Reason.ANDROID_VERSION), c.state.value)
        assertEquals(0, link.connects)
    }

    @Test
    fun `no permission asks for it`() = runTest {
        rules("pb")
        link.permission = false
        val c = controller()
        c.attach()
        c.setWanted(true)
        advanceUntilIdle()
        assertEquals(ShizukuState.NeedsPermission, c.state.value)
        link.permission = true
        c.onPermissionResult(true)
        advanceUntilIdle()
        assertTrue(c.state.value is ShizukuState.Enforced)
    }
}
