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
 */
class PlayStoreBillingManager(
    private val context: Context
) : BillingInterface, PurchasesUpdatedListener {

    private val mainHandler = Handler(Looper.getMainLooper())
    private var billingClient: BillingClient? = null
    private var connecting = false
    private val whenConnected = mutableListOf<(BillingClient) -> Unit>()
    private val productDetailsMap = mutableMapOf<String, ProductDetails>()
    private var pendingSuccessCallback: (() -> Unit)? = null
    private val ownedProducts = mutableSetOf<String>()

    // A purchase screen is open, or its purchase is being acknowledged: ending the connection now would lose the result
    private var purchaseFlowOpen = false
    private var acknowledgesPending = 0
    private var endAfterPurchaseFlow = false

    /** Runs [action] with a connected client, connecting first if needed. Dropped if the connection fails. */
    private fun withClient(action: (BillingClient) -> Unit) {
        endAfterPurchaseFlow = false
        val client = billingClient ?: newClient().also { billingClient = it }
        if (client.isReady) {
            action(client)
            return
        }
        whenConnected += action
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
                    waiting.forEach { it(client) }
                } else {
                    // No new attempt until billing is needed again
                    Logger.error("Setup failed: ${result.responseCode}")
                    endClient(client)
                }
            }

            override fun onBillingServiceDisconnected() = onMain {
                if (billingClient !== client) return@onMain
                // A connected client reconnects on its next call (enableAutoServiceReconnection)
                Logger.error("Service disconnected")
                if (connecting) {
                    connecting = false
                    whenConnected.clear()
                    endClient(client)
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
        if (purchaseFlowOpen || acknowledgesPending > 0) {
            Logger.debug { "[Billing] Ending the connection after the purchase flow" }
            endAfterPurchaseFlow = true
            return
        }
        val client = billingClient ?: return
        Logger.debug { "[Billing] Ending the connection" }
        connecting = false
        whenConnected.clear()
        pendingSuccessCallback = null
        endClient(client)
    }

    private fun onPurchaseFlowStep() {
        if (purchaseFlowOpen || acknowledgesPending > 0 || !endAfterPurchaseFlow) return
        endAfterPurchaseFlow = false
        endConnection()
    }

    private fun queryProducts(client: BillingClient) {
        val products = listOf(
            QueryProductDetailsParams.Product.newBuilder()
                .setProductId("all_features")
                .setProductType(BillingClient.ProductType.INAPP)
                .build(),
            QueryProductDetailsParams.Product.newBuilder()
                .setProductId("packet_logs")
                .setProductType(BillingClient.ProductType.INAPP)
                .build(),
            QueryProductDetailsParams.Product.newBuilder()
                .setProductId("notify_on_install")
                .setProductType(BillingClient.ProductType.INAPP)
                .build(),
            QueryProductDetailsParams.Product.newBuilder()
                .setProductId("custom_blocklist")
                .setProductType(BillingClient.ProductType.INAPP)
                .build(),
            QueryProductDetailsParams.Product.newBuilder()
                .setProductId("speed_notification")
                .setProductType(BillingClient.ProductType.INAPP)
                .build()
        )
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

    override fun checkExistingPurchases(onPremiumOwned: () -> Unit) {
        withClient { client ->
            client.queryPurchasesAsync(
                QueryPurchasesParams.newBuilder().setProductType(BillingClient.ProductType.INAPP).build()
            ) { billingResult, purchases -> onMain {
                if (billingResult.responseCode == BillingClient.BillingResponseCode.OK && purchases != null) {
                    // Clear and rebuild owned products cache
                    ownedProducts.clear()
                    purchases.forEach { purchase ->
                        if (purchase.purchaseState == Purchase.PurchaseState.PURCHASED) {
                            ownedProducts.addAll(purchase.products)
                            Logger.info("Owned product: ${purchase.products}")
                        }
                    }

                    val hasPremium = ownedProducts.contains("all_features")
                    if (hasPremium) {
                        Logger.info("User already owns premium features")
                        onPremiumOwned()
                    } else {
                        Logger.info("User owns individual features: $ownedProducts")
                    }
                } else {
                    Logger.error("Error checking existing purchases: ${billingResult.responseCode}")
                }
            } }
        }
    }

    override fun showPurchaseDialog(activity: Activity, productId: String, onSuccess: () -> Unit) {
        withClient { client ->
            pendingSuccessCallback = onSuccess

            client.queryPurchasesAsync(
                QueryPurchasesParams.newBuilder().setProductType(BillingClient.ProductType.INAPP).build()
            ) { billingResult, purchases -> onMain {
                if (billingResult.responseCode == BillingClient.BillingResponseCode.OK && purchases != null) {
                    if (purchases.any { it.products.contains(productId) && it.purchaseState == Purchase.PurchaseState.PURCHASED }) {
                        Logger.info("$productId already owned")
                        pendingSuccessCallback?.invoke()
                        pendingSuccessCallback = null
                        return@onMain
                    }
                } else {
                    Logger.error("Error querying purchases: ${billingResult.responseCode}")
                }

                productDetailsMap[productId]?.let { launchBillingFlow(client, activity, it) }
                    ?: refetchProduct(client, productId) { newPd ->
                        newPd?.let { launchBillingFlow(client, activity, it) }
                            ?: Logger.error("Missing ProductDetails for $productId")
                    }
            } }
        }
    }

    override fun isReady(): Boolean = billingClient?.isReady == true

    private fun launchBillingFlow(client: BillingClient, activity: Activity, details: ProductDetails) {
        if (activity.isFinishing || activity.isDestroyed) {
            Logger.error("Purchase screen not shown for ${details.productId}: the activity is gone")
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
            Logger.error("Launch failed: code=${result.responseCode} subCode=${result.responseCode}")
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
                purchases?.forEach { handlePurchase(it) }
            }
            BillingClient.BillingResponseCode.USER_CANCELED -> {
                Logger.info("User canceled purchase")
                pendingSuccessCallback = null
            }
            else -> {
                Logger.error("Purchases update failed: ${billingResult.responseCode}")
                pendingSuccessCallback = null
            }
        }
        onPurchaseFlowStep()
    }

    private fun handlePurchase(purchase: Purchase) {
        if (purchase.purchaseState == Purchase.PurchaseState.PURCHASED) {
            Logger.info("Purchase: ${purchase.products}")
            // Add to owned products cache
            ownedProducts.addAll(purchase.products)
            Logger.info("Updated owned products cache: $ownedProducts")

            val client = billingClient
            if (!purchase.isAcknowledged && client != null) {
                acknowledgesPending++
                client.acknowledgePurchase(
                    AcknowledgePurchaseParams.newBuilder()
                        .setPurchaseToken(purchase.purchaseToken)
                        .build()
                ) { ack -> onMain {
                    acknowledgesPending--
                    if (ack.responseCode == BillingClient.BillingResponseCode.OK) {
                        pendingSuccessCallback?.invoke()
                        pendingSuccessCallback = null
                    }
                    onPurchaseFlowStep()
                } }
            } else {
                pendingSuccessCallback?.invoke()
                pendingSuccessCallback = null
            }
        }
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
        val isOwned = ownedProducts.contains(productId) || ownedProducts.contains("all_features")
        Logger.info("Checking if $productId is owned: $isOwned (owned products: $ownedProducts)")
        return isOwned
    }
}
