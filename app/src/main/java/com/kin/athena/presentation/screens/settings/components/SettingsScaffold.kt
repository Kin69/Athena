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

package com.kin.athena.presentation.screens.settings.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.activity.compose.LocalActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.unit.dp
import com.kin.athena.presentation.components.material.MaterialBar
import com.kin.athena.presentation.components.material.MaterialScaffold
import com.kin.athena.presentation.components.PremiumFeatureChoiceDialog
import com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel

@Composable
fun SettingsScaffold(
    settings: SettingsViewModel,
    title: String,
    onBackNavClicked: () -> Unit,
    content: LazyListScope.() -> Unit
) {
    MaterialScaffold(
        topBar = {
            key(settings.settings.value) {
                MaterialBar(
                    title,
                    onBackNavClicked = onBackNavClicked
                )
            }
        },
        content = {
            LazyColumn(
                contentPadding = PaddingValues(start = 16.dp, top = 8.dp, end = 16.dp, bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(28.dp)
            ) {
                content()
            }
        }
    )

    // Premium feature choice dialog
    val activity = LocalActivity.current
    if (settings.showFeatureChoiceDialog.value) {
        settings.currentFeatureChoice.value?.let { choice ->
            PremiumFeatureChoiceDialog(
                featureName = choice.featureName,
                featureDescription = choice.featureDescription,
                singleFeaturePrice = settings.getProductPrice(choice.productId),
                fullPremiumPrice = settings.getProductPrice("all_features"),
                onSingleFeaturePurchase = {
                    settings.purchaseSingleFeature(activity)
                },
                onFullPremiumPurchase = {
                    settings.purchaseFullPremium(activity)
                },
                onDismiss = {
                    settings.dismissFeatureChoiceDialog()
                }
            )
        }
    }
}
