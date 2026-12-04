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

package com.kin.athena.domain.model

import androidx.room.ColumnInfo

/** The access columns of an app's row: what the Shizuku and root firewalls need from the app list. */
data class AccessRow(
    @ColumnInfo(name = "package_id") val packageID: String,
    @ColumnInfo(name = "uid") val uid: Int,
    @ColumnInfo(name = "internet_access") val internetAccess: Boolean,
    @ColumnInfo(name = "cellular_access") val cellularAccess: Boolean
)
