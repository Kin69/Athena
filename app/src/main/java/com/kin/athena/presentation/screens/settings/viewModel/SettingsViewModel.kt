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
package com.kin.athena.presentation.screens.settings.viewModel

import com.kin.athena.core.utils.extensions.hasNetwork
import android.app.Activity
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import androidx.core.os.LocaleListCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.kin.athena.BuildConfig
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import com.kin.athena.data.remote.VerifyLicenseUseCase
import com.kin.athena.data.service.billing.BillingProvider
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.preferences.PreferencesUseCases
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.CancellationException
import com.kin.athena.service.utils.manager.FirewallManager
import org.xmlpull.v1.XmlPullParser
import org.xmlpull.v1.XmlPullParserException
import java.io.IOException
import java.security.MessageDigest
import javax.inject.Inject
import java.security.NoSuchAlgorithmException
import com.kin.athena.domain.model.showsNotificationButtons

data class FeatureChoice(
    val featureName: String,
    val featureDescription: String,
    val productId: String,
    val onSuccess: () -> Unit
)

@HiltViewModel
class SettingsViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    private val preferenceUseCases: PreferencesUseCases,
    private val verifyLicenseUseCase: VerifyLicenseUseCase,
    private val billingProvider: BillingProvider,
    private val firewallManager: FirewallManager
) : ViewModel() {

    private val _settings = mutableStateOf(Settings())
    val settings: State<Settings> = _settings

    // Premium feature choice dialog state
    private val _showFeatureChoiceDialog = mutableStateOf(false)
    val showFeatureChoiceDialog: State<Boolean> = _showFeatureChoiceDialog
    
    private val _currentFeatureChoice = mutableStateOf<FeatureChoice?>(null)
    val currentFeatureChoice: State<FeatureChoice?> = _currentFeatureChoice
    val version: String = BuildConfig.VERSION_NAME
    val build: String = BuildConfig.BUILD_TYPE
    
    // Callback for when app filtering settings change
    var onAppFilteringSettingsChanged: (() -> Unit)? = null

    init {
        runBlocking {
            loadSettings()
        }
    }

    /** Unlocks what [key] was bought for; the dialog it is typed in shows the result. */
    fun verifyLicense(key: String, onResult: (LicenseCheck) -> Unit) {
        // Never log the key itself
        Logger.debug { "[Settings] License verification requested" }
        if (!context.hasNetwork()) return onResult(LicenseCheck.Offline)
        viewModelScope.launch {
            verifyLicenseUseCase.invoke(key).fold(
                ifSuccess = { licenseResponse ->
                    Logger.debug { "[Settings] License verification result valid=${licenseResponse.valid}" }
                    val error = licenseResponse.error.orEmpty()
                    if (licenseResponse.valid == true) {
                        update(settings.value.copy(premiumUnlocked = true))
                        onResult(LicenseCheck.Activated)
                    } else {
                        // LicenseRepositoryImpl puts what went wrong into the text
                        onResult(
                            when {
                                error.startsWith("Network error") -> LicenseCheck.Offline
                                error.startsWith("Server error: 5") || error.startsWith("Unexpected error") -> LicenseCheck.Failed
                                else -> LicenseCheck.Invalid
                            }
                        )
                    }
                },
                ifFailure = { error ->
                    Logger.debug { "[Settings] License verification failed: ${error.message}" }
                    onResult(LicenseCheck.Failed)
                }
            )
        }
    }

    /** [activity] shows the purchase screen; it is passed on for this purchase only. */
    fun startBilling(activity: Activity?, item: String, onSuccess: () -> Unit) {
        if (settings.value.premiumUnlocked) {
            Logger.info("Premium already unlocked, calling onSuccess")
            onSuccess()
        } else if (activity == null) {
            Logger.error("No activity to show the purchase of $item")
        } else {
            billingProvider.getBillingInterface().showPurchaseDialog(activity, item, onSuccess)
        }
    }

    /** Play's price; Premium shows [FALLBACK_PREMIUM_PRICE] while Play gives none (not connected, unavailable) */
    fun getProductPrice(productId: String): String? {
        return billingProvider.getBillingInterface().getProductPrice(productId)
            ?: if (productId == "all_features") FALLBACK_PREMIUM_PRICE else null
    }

    fun calculateOriginalPrice(currentPrice: String?): String? {
        if (currentPrice == null) return null
        // Extract numeric value from price string (e.g., "$4.99" -> 4.99)
        val numericPrice = currentPrice.replace(Regex("[^\\d.]"), "").toDoubleOrNull()
        return if (numericPrice != null) {
            val originalPrice = numericPrice * 1.2 // 20% higher
            val currencySymbol = currentPrice.replace(Regex("[\\d.]"), "")
            String.format("%.2f", originalPrice).let { 
                currencySymbol + it
            }
        } else currentPrice
    }

    fun showFeatureChoiceDialog(
        featureName: String,
        featureDescription: String,
        productId: String,
        onSuccess: () -> Unit
    ) {
        // Check if already unlocked before showing dialog
        if (settings.value.premiumUnlocked) {
            Logger.info("Premium already unlocked, executing onSuccess without showing dialog")
            onSuccess()
            return
        }

        // Check if this specific product is already owned
        val isOwned = billingProvider.getBillingInterface().isProductOwned(productId)
        if (isOwned) {
            Logger.info("Product $productId already owned, executing onSuccess without showing dialog")
            onSuccess()
            return
        }

        Logger.debug { "[Settings] SettingsViewModel(${this.hashCode()}) - Setting dialog state to true" }
        _currentFeatureChoice.value = FeatureChoice(
            featureName = featureName,
            featureDescription = featureDescription,
            productId = productId,
            onSuccess = onSuccess
        )
        _showFeatureChoiceDialog.value = true
        Logger.debug { "[Settings] SettingsViewModel(${this.hashCode()}) - Dialog state is now: ${_showFeatureChoiceDialog.value}" }
    }

    fun dismissFeatureChoiceDialog() {
        _showFeatureChoiceDialog.value = false
        _currentFeatureChoice.value = null
    }

    fun purchaseSingleFeature(activity: Activity?) {
        currentFeatureChoice.value?.let { choice ->
            startBilling(activity, choice.productId, choice.onSuccess)
            dismissFeatureChoiceDialog()
        }
    }

    fun purchaseFullPremium(activity: Activity?) {
        currentFeatureChoice.value?.let { choice ->
            startBilling(activity, "all_features") {
                choice.onSuccess()
                // Also unlock premium globally
                update(settings.value.copy(premiumUnlocked = true))
            }
            dismissFeatureChoiceDialog()
        }
    }

    private suspend fun loadSettings() {
        val result = preferenceUseCases.loadSettings.execute()
        result.fold(
            ifSuccess = { loadedSettings ->
                _settings.value = loadedSettings
            }
        )
    }

    // The app opens on the lock screen whenever it has a lock; the route is still saved for older versions
    fun updateDefaultRoute(route: String) {
        Logger.debug { "[Settings] defaultRoute=$route" }
        _settings.value = _settings.value.copy(defaultRoute = route)
        viewModelScope.launch {
            save(_settings.value)
        }
    }

    // firewallRunning, vpnRestartTimes and the IPv6, root and Shizuku fields are written by the firewalls: keep their stored
    // values, not this copy. allowIpv6 only counts when the user changed it, as the VPN can turn it off.
    private suspend fun save(settings: Settings, ipv6Changed: Boolean = false) = preferenceUseCases.updateSettings.execute { stored ->
        settings.copy(
            firewallRunning = stored.firewallRunning,
            firewallRunningUnknown = stored.firewallRunningUnknown,
            vpnRestartTimes = stored.vpnRestartTimes,
            allowIpv6 = if (ipv6Changed) settings.allowIpv6 else stored.allowIpv6,
            ipv6Starts = if (ipv6Changed) "" else stored.ipv6Starts,
            ipv6LeakBuild = stored.ipv6LeakBuild,
            rootRulesInstalled = stored.rootRulesInstalled,
            rootBootId = stored.rootBootId,
            shizukuOwnedAppIds = stored.shizukuOwnedAppIds,
            shizukuChainFoundOff = stored.shizukuChainFoundOff,
            shizukuMeteredAppIds = stored.shizukuMeteredAppIds,
            shizukuWifiAppIds = stored.shizukuWifiAppIds,
            privateDnsApplied = stored.privateDnsApplied,
            privateDnsPreviousMode = stored.privateDnsPreviousMode,
            privateDnsPreviousHost = stored.privateDnsPreviousHost,
            privateDnsOverridden = stored.privateDnsOverridden
        )
    }

    fun clearRootRules() = firewallManager.clearRoot()

    /**
     * Applies [patch] to the current settings as a change in the screens does, and returns once it is saved and its
     * effects ran: the settings before and after, or null when the save failed. For a backup restore, which must not
     * change anything the backup does not hold.
     */
    suspend fun restore(patch: (Settings) -> Settings): Pair<Settings, Settings>? {
        val before = _settings.value
        val after = patch(before)
        var saved = false
        update(after) { saved = true }.join()
        return if (saved) before to after else null
    }

    fun update(newSettings: Settings, onSuccess: (() -> Unit)? = null): Job {
        val oldSettings = _settings.value
        val ipv6Changed = oldSettings.allowIpv6 != newSettings.allowIpv6
        Logger.debug { "[Settings] Changed ${settingsDiff(oldSettings, newSettings)}" }
        _settings.value = newSettings.copy()

        // Check if app filtering settings changed and trigger reload IMMEDIATELY
        if (oldSettings.showSystemPackages != newSettings.showSystemPackages ||
            oldSettings.showOfflinePackages != newSettings.showOfflinePackages) {
            Logger.info("SettingsViewModel: App filtering settings changed, triggering immediate app reload")
            onAppFilteringSettingsChanged?.invoke()
        }

        return viewModelScope.launch {
            try {
                save(newSettings, ipv6Changed).fold(
                    ifSuccess = {
                        // Root mode turned off: its rules go before another mode starts
                        if (oldSettings.useRootMode == true && newSettings.useRootMode != true) firewallManager.leaveRoot()
                        // The same for Shizuku mode: its blocks and its Private DNS hostname
                        if (oldSettings.useShizukuMode == true && newSettings.useShizukuMode != true) firewallManager.leaveShizuku()

                        // After the save: root mode reads the logs setting back from Settings
                        if (oldSettings.logs != newSettings.logs) firewallManager.updateLogs(newSettings.logs)

                        // After the save, as every mode reads the defaults back from Settings: apps without a row
                        // follow them at once (new installs read them when they are saved)
                        if (oldSettings.wiFiDefault != newSettings.wiFiDefault || oldSettings.cellularDefault != newSettings.cellularDefault) {
                            Logger.debug { "[Settings] New app defaults wifi=${newSettings.wiFiDefault} cell=${newSettings.cellularDefault}, updating the rules" }
                            firewallManager.updateFirewallRules(null)
                        }

                        // Check if blockPort80 setting changed
                        if (oldSettings.blockPort80 != newSettings.blockPort80) {
                            Logger.debug { "[Settings] blockPort80 changed, updating the HTTP rule" }
                            firewallManager.updateHttpSettings()
                        }
                        if (oldSettings.useNetworkDnsOnCaptivePortal != newSettings.useNetworkDnsOnCaptivePortal) {
                            Logger.debug { "[Settings] useNetworkDnsOnCaptivePortal changed, updating the captive portal DNS" }
                            firewallManager.updateCaptivePortalDns()
                        }

                        if (ipv6Changed) firewallManager.updateIpv6()
                        // The notification's buttons follow the app lock
                        if (oldSettings.showsNotificationButtons() != newSettings.showsNotificationButtons()) {
                            Logger.debug { "[Settings] Notification buttons ${if (newSettings.showsNotificationButtons()) "shown" else "hidden"}" }
                            firewallManager.updateNotification()
                        }

                        onSuccess?.invoke()
                    },
                    ifFailure = { error ->
                        Logger.error("Failed to save settings: ${error.message}", error)
                    }
                )
            } catch (e: CancellationException) {
                // Don't log cancellation as error - it's expected behavior
                Logger.debug("Settings update cancelled")
                throw e // Re-throw to properly cancel the coroutine
            } catch (e: Exception) {
                Logger.error("Error updating settings: ${e.message}", e)
            }
        }
    }


    fun getAppSignature(): String? {
        return try {
            val packageInfo: PackageInfo = context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
            val signatures = packageInfo.signatures

            if (signatures != null) {
                for (signature in signatures) {
                    val cert = signature.toByteArray()
                    val md = MessageDigest.getInstance("SHA-256")
                    val digest = md.digest(cert)
                    val hexString = digest.joinToString("") { "%02x".format(it) }
                    return hexString
                }
            }
        null
        } catch (e: PackageManager.NameNotFoundException) {
            Logger.error("Failed to read the app signature", e)
            null
        } catch (e: NoSuchAlgorithmException) {
            Logger.error("Failed to read the app signature", e)
            null
        }
    }

    // Debug builds only: the settings that differ, as name=old->new. Lock secrets only say that they changed.
    private fun settingsDiff(old: Settings, new: Settings): String {
        val changes = Settings::class.java.declaredFields.mapNotNull { field ->
            field.isAccessible = true
            val before = field.get(old)
            val after = field.get(new)
            when {
                before == after -> null
                field.name in SECRET_SETTINGS -> "${field.name}=<changed, set=${after != null}>"
                else -> "${field.name}=$before->$after"
            }
        }
        return if (changes.isEmpty()) "nothing" else changes.joinToString(" ")
    }

    fun getSupportedLanguages(context: Context): Map<String, String> {
        val localeList = getLocaleListFromXml(context)
        val map = mutableMapOf<String, String>()

        for (a in 0 until localeList.size()) {
            localeList[a].let {
                it?.let { it1 -> map.put(it1.getDisplayName(it), it.toLanguageTag()) }
            }
        }
        return map
    }

    // Taken from: https://stackoverflow.com/questions/74114067/get-list-of-locales-from-locale-config-in-android-13
    private fun getLocaleListFromXml(context: Context): LocaleListCompat {
        val tagsList = mutableListOf<CharSequence>()
        try {
            val xpp: XmlPullParser = context.resources.getXml(R.xml.locales_config)
            while (xpp.eventType != XmlPullParser.END_DOCUMENT) {
                if (xpp.eventType == XmlPullParser.START_TAG) {
                    if (xpp.name == "locale") {
                        tagsList.add(xpp.getAttributeValue(0))
                    }
                }
                xpp.next()
            }
        } catch (e: XmlPullParserException) {
            Logger.error("Failed to read locales_config", e)
        } catch (e: IOException) {
            Logger.error("Failed to read locales_config", e)
        }

        return LocaleListCompat.forLanguageTags(tagsList.joinToString(","))
    }
    
    fun isProductOwned(productId: String): Boolean {
        return billingProvider.getBillingInterface().isProductOwned(productId)
    }

    private companion object {
        val SECRET_SETTINGS = setOf("passcode", "pattern")
    }
}

private const val FALLBACK_PREMIUM_PRICE = "$4.99"
