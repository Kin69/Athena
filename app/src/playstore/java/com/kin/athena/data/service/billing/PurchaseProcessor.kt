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

import com.kin.athena.core.logging.Logger

/** A Play purchase as [PurchaseProcessor] needs it, without the billing library's types. */
class PlayPurchase(
    val token: String,
    val products: List<String>,
    val state: State,
    val acknowledged: Boolean
) {
    enum class State { PURCHASED, PENDING, OTHER }
}

/** How an acknowledgement ended: done, worth another try (service or network trouble), or refused for good. */
enum class AckResult { OK, RETRY, FAILED }

/**
 * Grants and acknowledges Play purchases, the same way for the purchase callback and for every purchase query.
 *
 * A purchase is granted once it is PURCHASED and all its products are [knownProducts]. A PENDING one gets nothing until
 * a later callback or query reports it PURCHASED. Play refunds a purchase that is not acknowledged within 3 days, so every
 * granted purchase Play has not acknowledged yet is acknowledged here: one call per purchase at a time, transient failures
 * retried with backoff, and one still unacknowledged after the last try is acknowledged by the next query.
 *
 * Nothing is ever taken away: [ownedProducts] only grows, and a failed or empty query changes nothing.
 * Main thread only; [acknowledge] and [schedule] call back on it.
 */
class PurchaseProcessor(
    private val knownProducts: Set<String>,
    private val acknowledge: (token: String, onResult: (AckResult) -> Unit) -> Unit,
    private val schedule: (delayMillis: Long, block: () -> Unit) -> Unit,
    private val onGranted: (products: List<String>) -> Unit,
    private val onIdle: () -> Unit
) {
    private val owned = mutableSetOf<String>()

    // Purchase tokens: being acknowledged now, and acknowledged by this process (a purchase passed in again before Play
    // reports it acknowledged is not acknowledged twice). Never logged.
    private val acknowledging = mutableSetOf<String>()
    private val acknowledged = mutableSetOf<String>()

    val ownedProducts: Set<String> get() = owned

    /** An acknowledgement is running or waiting for its next try. */
    val isAcknowledging: Boolean get() = acknowledging.isNotEmpty()

    /** [purchases] from the purchase callback or from a successful query. */
    fun process(purchases: List<PlayPurchase>) {
        purchases.forEach { handle(it) }
    }

    private fun handle(purchase: PlayPurchase) {
        when (purchase.state) {
            PlayPurchase.State.PURCHASED -> Unit
            PlayPurchase.State.PENDING -> {
                Logger.info("Purchase pending: ${purchase.products}, granted once the payment completes")
                return
            }
            PlayPurchase.State.OTHER -> return
        }
        if (purchase.products.isEmpty() || !knownProducts.containsAll(purchase.products)) {
            Logger.error("Purchase not granted, unknown products: ${purchase.products}")
            return
        }
        owned += purchase.products
        onGranted(purchase.products)

        val token = purchase.token
        if (purchase.acknowledged || token in acknowledged || token in acknowledging) return
        acknowledging += token
        tryAcknowledge(purchase, attempt = 1)
    }

    private fun tryAcknowledge(purchase: PlayPurchase, attempt: Int) {
        acknowledge(purchase.token) { result ->
            when {
                result == AckResult.OK -> {
                    Logger.info("Purchase acknowledged: ${purchase.products}")
                    acknowledged += purchase.token
                    finish(purchase.token)
                }
                result == AckResult.RETRY && attempt < MAX_ACK_ATTEMPTS -> {
                    val delay = FIRST_RETRY_MILLIS shl (attempt - 1)
                    Logger.warn("Acknowledging ${purchase.products} failed (try $attempt), next try in $delay ms")
                    schedule(delay) { tryAcknowledge(purchase, attempt + 1) }
                }
                else -> {
                    Logger.error("Acknowledging ${purchase.products} failed after $attempt tries ($result), the next purchase query tries again")
                    finish(purchase.token)
                }
            }
        }
    }

    private fun finish(token: String) {
        acknowledging -= token
        if (acknowledging.isEmpty()) onIdle()
    }

    private companion object {
        // Tries 1 s, 2 s, 4 s and 8 s apart
        const val MAX_ACK_ATTEMPTS = 5
        const val FIRST_RETRY_MILLIS = 1000L
    }
}
