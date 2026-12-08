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

package com.kin.athena.presentation.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Dp
import com.kin.athena.data.cache.AppIcon
import com.kin.athena.data.cache.AppIconCache
import com.kin.athena.domain.model.Application

/** How an app icon shown [size] wide is drawn; [tintColor] colours themed icons when [useDynamicIcon] is on */
@Composable
fun rememberIconRequest(size: Dp, useDynamicIcon: Boolean = false, tintColor: Color = Color.Unspecified): AppIconCache.Request {
    val sizePx = with(LocalDensity.current) { size.roundToPx() }
    val tint = if (useDynamicIcon) tintColor.toArgb() else 0
    return remember(sizePx, useDynamicIcon, tint) { AppIconCache.Request(sizePx, useDynamicIcon, tint) }
}

/**
 * [application]'s icon from [cache]: [AppIcon.Loading] until it is loaded, off the main thread, and loaded again when
 * the cache dropped the app's icons. A row keeps the icon it shows when the cache is cleared.
 */
@Composable
fun rememberAppIcon(cache: AppIconCache, application: Application, request: AppIconCache.Request): AppIcon {
    val removed by cache.removed.collectAsState()
    val icon by produceState(cache.cached(application.packageID, request) ?: AppIcon.Loading, application.packageID, request, removed) {
        value = cache.cached(application.packageID, request) ?: cache.load(application, request)
    }
    return icon
}

/** The bitmap to draw, null while the icon loads or if there is none */
@Composable
fun AppIcon.rememberImage(): ImageBitmap? {
    val bitmap = (this as? AppIcon.Loaded)?.bitmap
    return remember(bitmap) { bitmap?.asImageBitmap() }
}
