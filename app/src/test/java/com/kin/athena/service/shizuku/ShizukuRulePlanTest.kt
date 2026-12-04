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
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ShizukuRulePlanTest {

    private fun row(pkg: String, wifi: Boolean, cell: Boolean) = AccessRow(pkg, wifi, cell)

    private val uids = mapOf(
        "a.allowed" to 10100,
        "w.wifi" to 10101,
        "c.cell" to 10102,
        "b.both" to 10103,
        "s.shared1" to 10104,
        "s.shared2" to 10104,
        "sys.app" to 1000,
        ShizukuRulePlan.SHIZUKU_PACKAGE to 10200
    )

    @Test
    fun `either network off denies the app`() {
        val plan = ShizukuRulePlan.build(
            listOf(row("a.allowed", true, true), row("w.wifi", false, true), row("c.cell", true, false), row("b.both", false, false)),
            uids
        )!!
        assertArrayEquals(intArrayOf(10101, 10102, 10103), plan.deny)
        assertArrayEquals(intArrayOf(10100), plan.allowedAppIds)
    }

    @Test
    fun `shared uid is denied if one of its apps is`() {
        val plan = ShizukuRulePlan.build(listOf(row("s.shared1", false, false), row("s.shared2", true, true)), uids)!!
        assertArrayEquals(intArrayOf(10104), plan.deny)
        assertEquals(listOf("s.shared2"), plan.sharedBlocked)
        assertArrayEquals(intArrayOf(), plan.allowedAppIds)
    }

    @Test
    fun `system uids and the Shizuku app are never sent`() {
        val plan = ShizukuRulePlan.build(listOf(row("sys.app", false, false), row(ShizukuRulePlan.SHIZUKU_PACKAGE, false, false)), uids)!!
        assertArrayEquals(intArrayOf(), plan.deny)
        assertEquals(ShizukuRulePlan.SYSTEM_UID, plan.notBlockable["sys.app"])
        assertEquals(ShizukuRulePlan.SHIZUKU_APP, plan.notBlockable[ShizukuRulePlan.SHIZUKU_PACKAGE])
        // An earlier version may have denied Shizuku: the first apply releases it
        assertArrayEquals(intArrayOf(10200), plan.releaseFor(emptySet(), seed = true))
    }

    @Test
    fun `the uid comes from Android, not from the row`() {
        // Reinstalled: Android has a new uid; the stored one is not part of AccessRow at all
        val plan = ShizukuRulePlan.build(listOf(row("b.both", false, false)), mapOf("b.both" to 10333))!!
        assertArrayEquals(intArrayOf(10333), plan.deny)
    }

    @Test
    fun `a secondary user's uid is reduced to its app id`() {
        val plan = ShizukuRulePlan.build(listOf(row("b.both", false, false)), mapOf("b.both" to 1010103))!!
        assertArrayEquals(intArrayOf(10103), plan.deny)
    }

    @Test
    fun `a package Android does not have is skipped`() {
        val plan = ShizukuRulePlan.build(listOf(row("gone.app", false, false)), uids)!!
        assertArrayEquals(intArrayOf(), plan.deny)
        assertEquals(listOf("gone.app"), plan.notInstalled)
    }

    @Test
    fun `no plan without the package list`() {
        assertNull(ShizukuRulePlan.build(listOf(row("b.both", false, false)), null))
    }

    @Test
    fun `an empty app list is a valid empty plan`() {
        val plan = ShizukuRulePlan.build(emptyList(), uids)!!
        assertArrayEquals(intArrayOf(), plan.deny)
    }

    @Test
    fun `release is what Athena owned and no longer wants, plus every allowed app on the first apply`() {
        val plan = ShizukuRulePlan.build(listOf(row("a.allowed", true, true), row("b.both", false, false)), uids)!!
        assertArrayEquals(intArrayOf(10055), plan.releaseFor(setOf(10055, 10103), seed = false))
        assertArrayEquals(intArrayOf(10055, 10100), plan.releaseFor(setOf(10055, 10103), seed = true))
    }

    private fun sync(failed: Map<Int, String> = emptyMap(), users: IntArray = intArrayOf(0), chainError: String? = null, error: String? = null) =
        SyncResult(users, 0, failed, chainError, error)

    private fun snapshot(rules: Map<Int, Int>, chain: Int = 1, users: IntArray = intArrayOf(0), verify: String = ChainSnapshot.VERIFY_GETTERS) =
        ChainSnapshot(users, chain, rules.keys.toIntArray(), rules.values.toIntArray(), null, verify, null)

    private val twoApps = ShizukuRulePlan.build(listOf(row("w.wifi", false, true), row("b.both", false, false), row("sys.app", false, true)), uids)!!

    @Test
    fun `all denied reads back as enforced`() {
        val result = twoApps.evaluate(sync(), snapshot(mapOf(10101 to 2, 10103 to 2)), IntArray(0))
        assertEquals(ShizukuEnforcement.Overall.ENFORCED, result.overall)
        assertEquals(AppEnforcement.ENFORCED, result.apps["w.wifi"]?.enforcement)
        assertEquals(AppEnforcement.NOT_BLOCKABLE, result.apps["sys.app"]?.enforcement)
    }

    @Test
    fun `one app read back as allowed is partial`() {
        val result = twoApps.evaluate(sync(), snapshot(mapOf(10101 to 2, 10103 to 1)), IntArray(0))
        assertEquals(ShizukuEnforcement.Overall.PARTIAL, result.overall)
        assertEquals(AppEnforcement.FAILED, result.apps["b.both"]?.enforcement)
    }

    @Test
    fun `unreadable rules are unverified, not failed`() {
        val result = twoApps.evaluate(sync(), snapshot(mapOf(10101 to -1, 10103 to -1), chain = -1, verify = ChainSnapshot.VERIFY_NONE), IntArray(0))
        assertEquals(ShizukuEnforcement.Overall.ENFORCED, result.overall)
        assertEquals(2, result.count(AppEnforcement.UNVERIFIED))
    }

    @Test
    fun `the chain read back as off fails`() {
        val result = twoApps.evaluate(sync(), snapshot(mapOf(10101 to 2, 10103 to 2), chain = 0), IntArray(0))
        assertEquals(ShizukuEnforcement.Overall.FAILED, result.overall)
        assertEquals(ShizukuRulePlan.CHAIN_OFF, result.reason)
    }

    @Test
    fun `a failed write is reported per app`() {
        val result = twoApps.evaluate(sync(failed = mapOf(10103 to "java.lang.SecurityException: no")), snapshot(mapOf(10101 to 2, 10103 to 1)), IntArray(0))
        assertEquals(ShizukuEnforcement.Overall.PARTIAL, result.overall)
        assertEquals("java.lang.SecurityException: no", result.apps["b.both"]?.detail)
    }

    @Test
    fun `a work profile copy not denied makes it partial`() {
        val users = intArrayOf(0, 10)
        val rules = mapOf(10101 to 2, 1010101 to 2, 10103 to 2, 1010103 to 1)
        val result = twoApps.evaluate(sync(users = users), snapshot(rules, users = users), IntArray(0))
        assertEquals(ShizukuEnforcement.Overall.PARTIAL, result.overall)
        assertEquals(AppEnforcement.FAILED, result.apps["b.both"]?.enforcement)
        assertEquals(AppEnforcement.ENFORCED, result.apps["w.wifi"]?.enforcement)
    }

    @Test
    fun `a release that failed stays owned`() {
        val result = twoApps.evaluate(sync(failed = mapOf(10055 to "boom")), snapshot(mapOf(10101 to 2, 10103 to 2)), intArrayOf(10055, 10056))
        assertEquals(setOf(10055), result.stillOwned)
    }

    @Test
    fun `in force only when every denied uid reads denied and the chain is on`() {
        assertTrue(twoApps.isInForce(snapshot(mapOf(10101 to 2, 10103 to 2))))
        assertEquals(false, twoApps.isInForce(snapshot(mapOf(10101 to 2, 10103 to 1))))
        assertEquals(false, twoApps.isInForce(snapshot(mapOf(10101 to 2, 10103 to 2), chain = 0)))
        assertEquals(false, twoApps.isInForce(snapshot(mapOf(10101 to -1, 10103 to -1), verify = ChainSnapshot.VERIFY_NONE)))
    }
}
