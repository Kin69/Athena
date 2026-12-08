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

package com.kin.athena.presentation.screens.settings.subSettings.logs.viewModel

import com.kin.athena.domain.model.Log
import com.kin.athena.service.firewall.model.FirewallResult

/**
 * The Logs screen's entries in memory, updated with only the entries that were added or deleted at the oldest end.
 * Entries of one app in a row form a group (entries without an app are skipped), and a group shows each
 * destination (ip, port, verdict) once, at its first entry. A group that did not change keeps its list instance.
 * Not thread-safe: used by one collector at a time.
 */
class LogGroups {

    private class Group(val uid: Int) {
        // Every entry of the group, oldest first
        val entries = ArrayList<Log>()
        private val seen = HashSet<Triple<String, String, FirewallResult>>()
        var shown: List<Log> = emptyList()
            private set

        fun add(added: List<Log>) {
            val new = ArrayList<Log>()
            for (log in added) {
                entries.add(log)
                if (seen.add(log.destination())) new.add(log)
            }
            if (new.isNotEmpty()) shown = shown + new
        }

        fun dropBefore(id: Int) {
            entries.subList(0, entries.indexOfFirst { it.id >= id }).clear()
            seen.clear()
            shown = entries.filter { seen.add(it.destination()) }
        }

        private fun Log.destination() = Triple(destinationIP, destinationPort, packetStatus)
    }

    // Oldest group first
    private val groups = ArrayDeque<Group>()

    /** The highest id seen so far, also of skipped entries */
    var lastId = 0
        private set

    fun clear() {
        groups.clear()
        lastId = 0
    }

    /** Forgets the entries below [id], the ones deleted from the database. */
    fun dropBefore(id: Int) {
        while (groups.isNotEmpty()) {
            val oldest = groups.first()
            when {
                oldest.entries.last().id < id -> groups.removeFirst()
                oldest.entries.first().id < id -> { oldest.dropBefore(id); return }
                else -> return
            }
        }
    }

    /** Adds [logs], ordered by id and all newer than [lastId]. */
    fun append(logs: List<Log>) {
        var i = 0
        while (i < logs.size) {
            val uid = logs[i].packageID
            var j = i
            while (j < logs.size && (logs[j].packageID == uid || logs[j].packageID == -1)) j++
            val run = logs.subList(i, j).filter { it.packageID != -1 }
            if (run.isNotEmpty()) {
                val group = groups.lastOrNull()?.takeIf { it.uid == uid } ?: Group(uid).also { groups.addLast(it) }
                group.add(run)
            }
            i = j
        }
        logs.lastOrNull()?.let { lastId = maxOf(lastId, it.id) }
    }

    /** The groups, newest first */
    fun snapshot(): List<List<Log>> {
        val out = ArrayList<List<Log>>(groups.size)
        for (k in groups.indices.reversed()) out.add(groups[k].shown)
        return out
    }
}
