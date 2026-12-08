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

package com.kin.athena.data.service.billing

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

/** The process's one billing manager, on the application context; see PlayStoreBillingManager for its connection. */
@Singleton
class BillingProvider @Inject constructor(@ApplicationContext context: Context) {

    private val billingManager = PlayStoreBillingManager(context.applicationContext)

    fun getBillingInterface(): BillingInterface {
        return billingManager
    }

    /** The UI went away: the Play billing connection is ended until billing is needed again. */
    fun release() {
        billingManager.endConnection()
    }
}
