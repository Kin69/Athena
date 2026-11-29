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

/** What a package broadcast means for the app's row. */
sealed class PackageChange {
    abstract val packageId: String

    /** A new install. [application] is the app as Android has it now, with the access a new app gets. */
    data class Installed(val application: Application) : PackageChange() {
        override val packageId: String get() = application.packageID
    }

    /** An update or a split install: the same app with the same uid. Only its label and permissions can change. */
    data class Updated(val application: Application) : PackageChange() {
        override val packageId: String get() = application.packageID
    }

    /** An uninstall, not an update. [dataRemoved] is false for `pm uninstall -k`, where Android keeps the app's uid. */
    data class Removed(override val packageId: String, val dataRemoved: Boolean) : PackageChange()
}
