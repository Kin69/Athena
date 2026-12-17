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

package com.kin.athena.core.utils.constants

/**
 * Apps that phone makers preinstall as system apps but people use like any app they installed (browsers, YouTube,
 * mail, maps, stores). They are listed with the user's apps, so the default list shows them and search finds them;
 * the other system apps (services and components without an icon) stay behind "Show system apps".
 */
object VisibleSystemApps {
    val PACKAGES = setOf(
        // Google
        "com.android.chrome",
        "com.google.android.youtube",
        "com.google.android.apps.youtube.music",
        "com.google.android.apps.youtube.kids",
        "com.google.android.gm",
        "com.google.android.apps.maps",
        "com.google.android.googlequicksearchbox",
        "com.google.android.apps.photos",
        "com.google.android.apps.docs",
        "com.google.android.calendar",
        "com.google.android.keep",
        "com.google.android.apps.messaging",
        "com.google.android.apps.tachyon",
        "com.google.android.apps.translate",
        "com.google.android.apps.nbu.files",
        "com.google.android.apps.walletnfcrel",
        "com.google.android.apps.subscriptions.red",
        "com.google.android.apps.podcasts",
        "com.google.android.apps.magazines",
        "com.google.android.apps.chromecast.app",
        "com.google.android.videos",
        "com.google.android.apps.googleassistant",
        "com.android.vending",
        // Samsung
        "com.sec.android.app.sbrowser",
        "com.sec.android.app.samsungapps",
        "com.samsung.android.email.provider",
        "com.samsung.android.app.notes",
        "com.samsung.android.calendar",
        "com.samsung.android.messaging",
        "com.sec.android.gallery3d",
        "com.samsung.android.spay",
        "com.samsung.android.oneconnect",
        "com.samsung.android.voc",
        "com.samsung.android.game.gamehome",
        "com.samsung.android.app.tips",
        "com.samsung.android.weather",
        // Xiaomi, Huawei, Oppo, OnePlus, and the AOSP browser
        "com.mi.globalbrowser",
        "com.android.browser",
        "com.xiaomi.mipicks",
        "com.miui.player",
        "com.miui.videoplayer",
        "com.miui.gallery",
        "com.miui.weather2",
        "com.mi.android.globalFileexplorer",
        "com.huawei.browser",
        "com.huawei.appmarket",
        "com.heytap.browser",
        "com.heytap.market",
        "com.oppo.market",
        "com.oneplus.gallery",
        // Apps preinstalled by makers as system apps
        "com.microsoft.skydrive",
        "com.microsoft.office.outlook",
        "com.microsoft.office.officehubrow",
        "com.linkedin.android",
        "com.facebook.katana",
        "com.facebook.orca",
        "com.instagram.android",
        "com.netflix.mediaclient",
        "com.spotify.music",
        "com.amazon.mShop.android.shopping"
    )
}
