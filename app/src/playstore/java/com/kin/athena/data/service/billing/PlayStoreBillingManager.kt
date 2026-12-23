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

import android.app.Activity
import android.content.Context
import android.os.Handler
import android.os.Looper
import com.android.billingclient.api.*
import com.kin.athena.core.logging.Logger

/**
 * Play billing for the whole process, on the application context. It keeps no activity: the one that shows a
 * purchase is passed to [showPurchaseDialog] and used for that call only.
 *
 * The BillingClient is made when billing is first needed and ended by [endConnection] when the UI goes away (after
 * the result of an open purchase screen), so the Play billing connection and its threads do not stay with the VPN.
 * The next call makes a new one. Main thread only: the billing library calls back on its own threads, so every
 * callback is passed to the main thread first.
 *
 * Every connection queries the purchases, and [PurchaseProcessor] grants and acknowledges them, so a purchase whose
 * acknowledgement was missed (a pending payment completed later, no network, the app killed) is acknowledged before Play
 * refunds it. Premium is never taken away here: see PurchaseProcessor.
 */
class PlayStoreBillingManager(
    private val context: Context
) : BillingInterface, PurchasesUpdatedListener {

    private val mainHandler = Handler(Looper.getMainLooper())
    private var billingClient: BillingClient? = null
    private var connecting = false
    private val whenConnected = mutableListOf<Waiting>()
    private val productDetailsMap = mutableMapOf<String, ProductDetails>()

    // The purchase screen's product and what to do once it is granted
    private var pendingProductId: String? = null
    private var pendingSuccessCallback: (() -> Unit)? = null

    // Set by checkExistingPurchases until the connection ends: unlocks premium for a granted all_features purchase
    private var premiumListener: (() -> Unit)? = null

    private val processor = PurchaseProcessor(
        knownProducts = PRODUCTS.toSet(),
        acknowledge = ::acknowledgeOnPlay,
        schedule = { delayMillis, block -> mainHandler.postDelayed(block, delayMillis) },
        onGranted = ::onGranted,
        onIdle = ::onPurchaseFlowStep
    )

    // A purchase screen is open, or a purchase is being acknowledged: ending the connection now would lose the result
    private var purchaseFlowOpen = false
    private var endAfterPurchaseFlow = false

    private class Waiting(val action: (BillingClient) -> Unit, val onUnavailable: () -> Unit)

    /** Runs [action] with a connected client, connecting first if needed. [onUnavailable] runs if the connection fails. */
    private fun withClient(onUnavailable: () -> Unit = {}, action: (BillingClient) -> Unit) {
        endAfterPurchaseFlow = false
        useClient(onUnavailable, action)
    }

    /** As [withClient], but keeps an ending of the connection asked for meanwhile (for acknowledgements). */
    private fun useClient(onUnavailable: () -> Unit, action: (BillingClient) -> Unit) {
        val client = billingClient ?: newClient().also { billingClient = it }
        if (client.isReady) {
            action(client)
            return
        }
        whenConnected += Waiting(action, onUnavailable)
        if (connecting) return
        connecting = true
        Logger.debug { "[Billing] Connecting" }
        client.startConnection(object : BillingClientStateListener {
            override fun onBillingSetupFinished(result: BillingResult) = onMain {
                if (billingClient !== client) return@onMain
                connecting = false
                val waiting = whenConnected.toList()
                whenConnected.clear()
                if (result.responseCode == BillingClient.BillingResponseCode.OK) {
                    Logger.info("Billing client setup successful")
                    queryProducts(client)
                    queryPurchases(client)
                    waiting.forEach { it.action(client) }
                } else {
                    // No new attempt until billing is needed again
                    Logger.error("Setup failed: ${result.responseCode}")
                    endClient(client)
                    waiting.forEach { it.onUnavailable() }
                }
            }

            override fun onBillingServiceDisconnected() = onMain {
                if (billingClient !== client) return@onMain
                // A connected client reconnects on its next call (enableAutoServiceReconnection)
                Logger.error("Service disconnected")
                if (connecting) {
                    connecting = false
                    val waiting = whenConnected.toList()
                    whenConnected.clear()
                    endClient(client)
                    waiting.forEach { it.onUnavailable() }
                }
            }
        })
    }

    private fun onMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) block() else mainHandler.post(block)
    }

    private fun newClient(): BillingClient = BillingClient.newBuilder(context)
        .enableAutoServiceReconnection()
        .enablePendingPurchases(
            PendingPurchasesParams.newBuilder()
                .enableOneTimeProducts()
                .build()
        )
        .setListener(this)
        .build()

    private fun endClient(client: BillingClient) {
        if (billingClient === client) billingClient = null
        client.endConnection()
    }

    /** The UI went away: ends the billing connection now, or once the open purchase screen has its result. */
    fun endConnection() {
        if (purchaseFlowOpen || processor.isAcknowledging) {
            Logger.debug { "[Billing] Ending the connection after the purchase flow" }
            endAfterPurchaseFlow = true
            return
        }
        val client = billingClient ?: return
        Logger.debug { "[Billing] Ending the connection" }
        connecting = false
        whenConnected.clear()
        pendingProductId = null
        pendingSuccessCallback = null
        premiumListener = null
        endClient(client)
    }

    private fun onPurchaseFlowStep() {
        if (purchaseFlowOpen || processor.isAcknowledging || !endAfterPurchaseFlow) return
        endAfterPurchaseFlow = false
        endConnection()
    }

    private fun queryProducts(client: BillingClient) {
        val products = PRODUCTS.map { productId ->
            QueryProductDetailsParams.Product.newBuilder()
                .setProductId(productId)
                .setProductType(BillingClient.ProductType.INAPP)
                .build()
        }
        client.queryProductDetailsAsync(
            QueryProductDetailsParams.newBuilder().setProductList(products).build()
        ) { billingResult, productDetailsList -> onMain {
            if (billingResult.responseCode == BillingClient.BillingResponseCode.OK &&
                productDetailsList != null
            ) {
                productDetailsList.productDetailsList.forEach { pd ->
                    productDetailsMap[pd.productId] = pd
                    val price = pd.oneTimePurchaseOfferDetails?.formattedPrice ?: "Price not available"
                    Logger.info("Product fetched: ${pd.productId} - Price: $price")
                }
            } else {
                Logger.error("Failed product fetch: ${billingResult.responseCode}")
            }
        } }
    }

    /** The UI reads prices: connects to fetch them if they are missing and no connection is there to fetch them. */
    private fun loadProductsIfMissing() {
        if (productDetailsMap.isEmpty() && billingClient == null) withClient { }
    }

    /** Queries the purchases now, or once connected; [onPremiumOwned] runs for an all_features purchase until the connection ends. */
    override fun checkExistingPurchases(onPremiumOwned: () -> Unit) {
        premiumListener = onPremiumOwned
        val client = billingClient
        if (client != null && client.isReady) {
            queryPurchases(client)
        } else {
            // A new connection queries the purchases first
            withClient { }
        }
    }

    /**
     * Grants and acknowledges every purchase Play reports, then runs [then]. A failed query changes nothing: no network,
     * no Play account or billing unavailable says nothing about what was bought.
     */
    private fun queryPurchases(client: BillingClient, then: () -> Unit = {}) {
        client.queryPurchasesAsync(
            QueryPurchasesParams.newBuilder().setProductType(BillingClient.ProductType.INAPP).build()
        ) { billingResult, purchases -> onMain {
            if (billingResult.responseCode == BillingClient.BillingResponseCode.OK) {
                processor.process(purchases.map { it.toPlayPurchase() })
                Logger.info("Owned products: ${processor.ownedProducts}")
            } else {
                Logger.error("Error checking existing purchases: ${billingResult.responseCode}")
            }
            then()
        } }
    }

    private fun Purchase.toPlayPurchase() = PlayPurchase(
        token = purchaseToken,
        products = products,
        state = when (purchaseState) {
            Purchase.PurchaseState.PURCHASED -> PlayPurchase.State.PURCHASED
            Purchase.PurchaseState.PENDING -> PlayPurchase.State.PENDING
            else -> PlayPurchase.State.OTHER
        },
        acknowledged = isAcknowledged
    )

    /** A purchase of [products] was granted: unlocks premium for all_features and finishes the purchase screen's request. */
    private fun onGranted(products: List<String>) {
        if (PREMIUM in products) premiumListener?.invoke()
        if (pendingProductId in products) runPendingSuccess()
    }

    private fun runPendingSuccess() {
        val onSuccess = pendingSuccessCallback
        pendingProductId = null
        pendingSuccessCallback = null
        onSuccess?.invoke()
    }

    private fun acknowledgeOnPlay(token: String, onResult: (AckResult) -> Unit) {
        useClient(onUnavailable = { onResult(AckResult.RETRY) }) { client ->
            client.acknowledgePurchase(
                AcknowledgePurchaseParams.newBuilder()
                    .setPurchaseToken(token)
                    .build()
            ) { ack -> onMain {
                if (ack.responseCode != BillingClient.BillingResponseCode.OK) {
                    Logger.error("Acknowledge failed: code=${ack.responseCode}")
                }
                onResult(ackResultOf(ack.responseCode))
            } }
        }
    }

    private fun ackResultOf(responseCode: Int): AckResult = when (responseCode) {
        BillingClient.BillingResponseCode.OK -> AckResult.OK
        BillingClient.BillingResponseCode.SERVICE_DISCONNECTED,
        BillingClient.BillingResponseCode.SERVICE_UNAVAILABLE,
        BillingClient.BillingResponseCode.BILLING_UNAVAILABLE,
        BillingClient.BillingResponseCode.NETWORK_ERROR,
        BillingClient.BillingResponseCode.ERROR -> AckResult.RETRY
        else -> AckResult.FAILED
    }

    override fun showPurchaseDialog(activity: Activity, productId: String, onSuccess: () -> Unit) {
        withClient { client ->
            pendingProductId = productId
            pendingSuccessCallback = onSuccess

            queryPurchases(client) {
                if (productId in processor.ownedProducts) {
                    // Granted by the query, or earlier
                    Logger.info("$productId already owned")
                    if (pendingProductId == productId) runPendingSuccess()
                    return@queryPurchases
                }
                productDetailsMap[productId]?.let { launchBillingFlow(client, activity, it) }
                    ?: refetchProduct(client, productId) { newPd ->
                        newPd?.let { launchBillingFlow(client, activity, it) }
                            ?: Logger.error("Missing ProductDetails for $productId")
                    }
            }
        }
    }

    override fun isReady(): Boolean = billingClient?.isReady == true

    private fun launchBillingFlow(client: BillingClient, activity: Activity, details: ProductDetails) {
        if (activity.isFinishing || activity.isDestroyed) {
            Logger.error("Purchase screen not shown for ${details.productId}: the activity is gone")
            pendingProductId = null
            pendingSuccessCallback = null
            return
        }
        val params = BillingFlowParams.newBuilder()
            .setProductDetailsParamsList(
                listOf(
                    BillingFlowParams.ProductDetailsParams.newBuilder()
                        .setProductDetails(details)
                        .build()
                )
            ).build()
        val result = client.launchBillingFlow(activity, params)
        if (result.responseCode == BillingClient.BillingResponseCode.OK) {
            Logger.info("Flow launched for ${details.productId}")
            purchaseFlowOpen = true
        } else {
            Logger.error("Launch failed: code=${result.responseCode}")
            pendingProductId = null
            pendingSuccessCallback = null
        }
    }

    private fun refetchProduct(client: BillingClient, productId: String, callback: (ProductDetails?) -> Unit) {
        val prod = QueryProductDetailsParams.Product.newBuilder()
            .setProductId(productId)
            .setProductType(BillingClient.ProductType.INAPP)
            .build()
        client.queryProductDetailsAsync(
            QueryProductDetailsParams.newBuilder().setProductList(listOf(prod)).build()
        ) { billingResult, list -> onMain {
            if (billingResult.responseCode == BillingClient.BillingResponseCode.OK && list.productDetailsList.isNotEmpty()) {
                callback(list.productDetailsList.first())
            } else {
                Logger.error("Refetch failed for $productId: ${billingResult.responseCode}")
                callback(null)
            }
        } }
    }

    override fun onPurchasesUpdated(billingResult: BillingResult, purchases: MutableList<Purchase>?) = onMain {
        purchaseFlowOpen = false
        when (billingResult.responseCode) {
            BillingClient.BillingResponseCode.OK -> {
                val updated = purchases.orEmpty().map { it.toPlayPurchase() }
                processor.process(updated)
                // A pending payment is granted when it completes, by this callback or the next query
                if (updated.any { it.state == PlayPurchase.State.PENDING && pendingProductId in it.products }) {
                    pendingProductId = null
                    pendingSuccessCallback = null
                }
            }
            BillingClient.BillingResponseCode.ITEM_ALREADY_OWNED -> {
                // Bought before but not granted here yet: the query grants it and finishes the request
                Logger.info("Purchase already owned, querying the purchases")
                val client = billingClient
                if (client != null) {
                    queryPurchases(client) {
                        pendingProductId = null
                        pendingSuccessCallback = null
                    }
                } else {
                    pendingProductId = null
                    pendingSuccessCallback = null
                }
            }
            BillingClient.BillingResponseCode.USER_CANCELED -> {
                Logger.info("User canceled purchase")
                pendingProductId = null
                pendingSuccessCallback = null
            }
            else -> {
                Logger.error("Purchases update failed: ${billingResult.responseCode}")
                pendingProductId = null
                pendingSuccessCallback = null
            }
        }
        onPurchaseFlowStep()
    }

    override fun getProductPrice(productId: String): String? {
        loadProductsIfMissing()
        val price = productDetailsMap[productId]?.oneTimePurchaseOfferDetails?.formattedPrice
        Logger.info("Getting price for $productId: $price")
        return price
    }

    override fun getAllProductPrices(): Map<String, String> {
        loadProductsIfMissing()
        val prices = productDetailsMap.mapNotNull { (id, details) ->
            details.oneTimePurchaseOfferDetails?.formattedPrice?.let { price ->
                id to price
            }
        }.toMap()
        Logger.info("All product prices: $prices")
        return prices
    }

    override fun isProductOwned(productId: String): Boolean {
        val owned = processor.ownedProducts
        val isOwned = productId in owned || PREMIUM in owned
        Logger.info("Checking if $productId is owned: $isOwned (owned products: $owned)")
        return isOwned
    }

    private companion object {
        const val PREMIUM = "all_features"

        // speed_notification is not a product on Play: its price stays missing, so it is not offered on its own
        val PRODUCTS = listOf(PREMIUM, "packet_logs", "notify_on_install", "custom_blocklist", "speed_notification")
    }
}
