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

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ChainSyncTest {

    class Dead : RuntimeException("dead")

    /** ConnectivityService with a deny bit per uid, as the kernel map */
    class FakeChain(override val hasGetters: Boolean = true) : ChainApi {
        val denied = sortedSetOf<Int>()
        var chainOn = false
        val calls = mutableListOf<String>()
        var failUid: Int? = null
        var failAll: Throwable? = null
        var deadOnce = false

        private fun check() {
            failAll?.let { throw it }
            if (deadOnce) {
                deadOnce = false
                throw Dead()
            }
        }

        override fun setUidRule(uid: Int, rule: Int) {
            check()
            calls += "rule $uid $rule"
            if (uid == failUid) throw IllegalStateException("boom $uid")
            when (rule) {
                FirewallChain.RULE_DENY -> denied += uid
                else -> if (!denied.remove(uid)) throw IllegalStateException("android.os.ServiceSpecificException: sUidOwnerMap does not have entry for uid: $uid (code 2)")
            }
        }

        override fun setChainEnabled(enabled: Boolean) {
            check()
            calls += "chain $enabled"
            chainOn = enabled
        }

        override fun isChainEnabled(): Boolean = chainOn

        override fun uidRule(uid: Int): Int = if (uid in denied) FirewallChain.RULE_DENY else FirewallChain.RULE_ALLOW

        fun dump(): String = "current ownerMatch configuration: 1 ${if (chainOn) "OEM_DENY_3_MATCH" else "DOZABLE_MATCH"}\n" +
            "sUidOwnerMap:\n" + denied.joinToString("\n") { "  $it OEM_DENY_3_MATCH" }
    }

    private var connects = 0

    private fun sync(chain: FakeChain, users: IntArray = intArrayOf(0)) =
        ChainSync(connect = { connects++; chain }, users = { users }, dump = { chain.dump() }, isDeadObject = { it is Dead })

    @Test
    fun `denies, then releases, then turns the chain on, in every user`() {
        val chain = FakeChain()
        chain.denied += listOf(10050, 1010050)
        val result = sync(chain, intArrayOf(0, 10)).sync(intArrayOf(10100), intArrayOf(10050), enableChain = true)
        assertEquals(
            listOf("rule 10100 2", "rule 1010100 2", "rule 10050 0", "rule 1010050 0", "chain true"),
            chain.calls
        )
        assertEquals(sortedSetOf(10100, 1010100), chain.denied)
        assertTrue(result.failed.isEmpty())
        assertEquals(0, result.chainBefore)
        assertNull(result.error)
    }

    @Test
    fun `a release of a uid without a bit is skipped with getters and a success without`() {
        val withGetters = FakeChain(hasGetters = true)
        sync(withGetters).sync(IntArray(0), intArrayOf(10050), enableChain = false)
        assertEquals(emptyList<String>(), withGetters.calls)

        val noGetters = FakeChain(hasGetters = false)
        val result = sync(noGetters).sync(IntArray(0), intArrayOf(10050), enableChain = false)
        assertEquals(listOf("rule 10050 0"), noGetters.calls)
        assertTrue(result.failed.isEmpty())
    }

    @Test
    fun `a failed write is reported for its uid`() {
        val chain = FakeChain().apply { failUid = 10101 }
        val result = sync(chain).sync(intArrayOf(10100, 10101), IntArray(0), enableChain = true)
        assertEquals(setOf(10101), result.failed.keys)
        assertTrue(result.failed[10101]!!.contains("boom"))
        assertNull(result.error)
        assertTrue(chain.chainOn)
    }

    @Test
    fun `a dead ConnectivityService is connected again once`() {
        val chain = FakeChain().apply { deadOnce = true }
        val result = sync(chain).sync(intArrayOf(10100), IntArray(0), enableChain = true)
        assertTrue(result.failed.isEmpty())
        assertEquals(2, connects)
        assertTrue(10100 in chain.denied)
    }

    @Test
    fun `a permission error on every write is the batch's error`() {
        val chain = FakeChain().apply { failAll = SecurityException("no NETWORK_SETTINGS") }
        val result = sync(chain).sync(intArrayOf(10100), IntArray(0), enableChain = true)
        assertNotNull(result.error)
        assertTrue(result.error!!.contains("SecurityException"))
    }

    @Test
    fun `read back through the getters`() {
        val chain = FakeChain().apply { denied += 10100; chainOn = true }
        val snapshot = sync(chain, intArrayOf(0, 10)).snapshot(intArrayOf(10100), listAll = false)
        assertEquals(1, snapshot.chain)
        assertArrayEquals(intArrayOf(10100, 1010100), snapshot.uids)
        assertArrayEquals(intArrayOf(FirewallChain.RULE_DENY, FirewallChain.RULE_ALLOW), snapshot.rules)
        assertEquals(ChainSnapshot.VERIFY_GETTERS, snapshot.verify)
        assertNull(snapshot.denied)
    }

    @Test
    fun `read back from the dump without getters, with every denied uid`() {
        val chain = FakeChain(hasGetters = false).apply { denied += listOf(10100, 10777); chainOn = true }
        val snapshot = sync(chain).snapshot(intArrayOf(10100, 10200), listAll = true)
        assertEquals(1, snapshot.chain)
        assertArrayEquals(intArrayOf(FirewallChain.RULE_DENY, FirewallChain.RULE_ALLOW), snapshot.rules)
        assertEquals(ChainSnapshot.VERIFY_DUMPSYS, snapshot.verify)
        assertArrayEquals(intArrayOf(10100, 10777), snapshot.denied)
    }

    @Test
    fun `nothing readable is unverified`() {
        val chain = FakeChain(hasGetters = false)
        val snapshot = ChainSync({ chain }, { intArrayOf(0) }, { null }, { false }).snapshot(intArrayOf(10100), listAll = true)
        assertEquals(FirewallChain.UNKNOWN, snapshot.chain)
        assertArrayEquals(intArrayOf(FirewallChain.UNKNOWN), snapshot.rules)
        assertEquals(ChainSnapshot.VERIFY_NONE, snapshot.verify)
    }
}
