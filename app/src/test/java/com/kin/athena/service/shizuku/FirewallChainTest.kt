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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FirewallChainTest {

    // Shape of a Samsung Android 13 dump with a newer Connectivity module (uids changed)
    private val dumpChainOn = """
        TrafficController


        BPF map content:
          current ownerMatch configuration: 2560 OEM_DENY_1_MATCH OEM_DENY_3_MATCH
          current statsMap configuration: 1 SELECT_MAP_B

          sCookieTagMap:
            cookie=13756 tag=0xf8841318 uid=10056
            cookie=13657 tag=0x4000401 uid=9510229
          sUidOwnerMap:
            9510057 HAPPY_BOX_MATCH
            10221 PENALTY_BOX_USER_MATCH
            10368 OEM_DENY_1_MATCH
            10500 OEM_DENY_3_MATCH
            1010500 HAPPY_BOX_MATCH OEM_DENY_3_MATCH
            10600 OEM_DENY_1_MATCH OEM_DENY_3_MATCH
          sUidPermissionMap:
            10044 INTERNET
    """.trimIndent()

    // Shape of an Android 17 dump: chain 3 off, no deny bits
    private val dumpChainOff = """
        BPF map content:
          current ownerMatch configuration: 6688 RESTRICTED_MATCH OEM_DENY_1_MATCH BACKGROUND_MATCH
          sUidOwnerMap:
            10138 HAPPY_BOX_MATCH RESTRICTED_MATCH BACKGROUND_MATCH
            10145 RESTRICTED_MATCH
    """.trimIndent()

    @Test
    fun `dump gives the chain state and every OEM_DENY_3 uid`() {
        val parsed = TrafficControllerDump.parse(dumpChainOn)
        assertNotNull(parsed)
        assertTrue(parsed!!.chainOn)
        assertArrayEquals(intArrayOf(10500, 10600, 1010500), parsed.denied)
    }

    @Test
    fun `dump with the chain off and no bits`() {
        val parsed = TrafficControllerDump.parse(dumpChainOff)!!
        assertFalse(parsed.chainOn)
        assertArrayEquals(intArrayOf(), parsed.denied)
    }

    @Test
    fun `OEM_DENY_3 as part of a longer token does not count`() {
        val parsed = TrafficControllerDump.parse("current ownerMatch configuration: 1 XOEM_DENY_3_MATCH\nsUidOwnerMap:\n  10001 XOEM_DENY_3_MATCH")!!
        assertFalse(parsed.chainOn)
        assertArrayEquals(intArrayOf(), parsed.denied)
    }

    @Test
    fun `no dump or no configuration line is unreadable`() {
        assertNull(TrafficControllerDump.parse(null))
        assertNull(TrafficControllerDump.parse("Error: can't find service: connectivity"))
    }

    @Test
    fun `pm list users with a work profile and a clone user`() {
        val text = """
            Users:
            	UserInfo{0:Owner:c13} running
            	UserInfo{10:Work profile:1030} running
            	UserInfo{999:XSpace:801010} running
        """.trimIndent()
        assertArrayEquals(intArrayOf(0, 10, 999), UserListOutput.parse(text))
        assertArrayEquals(intArrayOf(0), UserListOutput.parse("Users:\n\tUserInfo{0:Owner:c13} running"))
    }

    @Test
    fun `release errors meaning there was nothing to clear`() {
        assertTrue(FirewallChain.isNoEntry("java.lang.IllegalStateException: android.os.ServiceSpecificException: sUidOwnerMap does not have entry for uid: 10123 (code 2)"))
        assertTrue(FirewallChain.isNoEntry("java.lang.IllegalStateException: Unable to set uid rule: No such file or directory"))
        assertFalse(FirewallChain.isNoEntry("java.lang.SecurityException: Neither user 2000 nor current process has android.permission.NETWORK_SETTINGS"))
        assertFalse(FirewallChain.isNoEntry(null))
    }

    @Test
    fun `uids of every user`() {
        assertEquals(1010123, FirewallChain.uidOf(10, 10123))
        assertEquals(10123, FirewallChain.appIdOf(1010123))
    }
}
