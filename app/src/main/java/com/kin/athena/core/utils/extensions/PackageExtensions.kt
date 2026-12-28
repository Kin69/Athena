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

package com.kin.athena.core.utils.extensions

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PackageManager.NameNotFoundException
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.PorterDuff
import android.graphics.PorterDuffXfermode
import android.graphics.drawable.AdaptiveIconDrawable
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.graphics.drawable.ShapeDrawable
import android.graphics.drawable.shapes.OvalShape
import android.os.Build
import android.os.SystemClock
import androidx.core.graphics.drawable.DrawableCompat
import com.kin.athena.BuildConfig
import com.kin.athena.core.logging.Logger
import com.kin.athena.domain.model.AccessRow
import com.kin.athena.domain.model.Application
import com.kin.athena.domain.model.PackageChange
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.usecase.application.ApplicationUseCases
import com.kin.athena.domain.usecase.application.UidChange
import kotlin.math.roundToInt
import com.kin.athena.core.utils.constants.VisibleSystemApps

fun Application.toApplicationInfo(packageManager: PackageManager): ApplicationInfo? {
    return try {
        packageManager.getApplicationInfo(packageID, PackageManager.GET_PERMISSIONS)
    } catch (e: NameNotFoundException) {
        null
    }
}

fun Application.getApplicationName(packageManager: PackageManager): String? {
    return try {
        val appInfo = toApplicationInfo(packageManager)
        appInfo?.let {
            packageManager.getApplicationLabel(appInfo).toString()
        }
    } catch (e: NameNotFoundException) {
        null
    }
}

fun Application.requiresNetworkPermissions(packageManager: PackageManager): Boolean {
    return try {
        val packageInfo = packageManager.getPackageInfo(this.packageID, PackageManager.GET_PERMISSIONS)
        val permissions = packageInfo.requestedPermissions ?: emptyArray()

        permissions.any { permission ->
            permission == "android.permission.INTERNET" || permission == "android.permission.ACCESS_NETWORK_STATE"
        }
    } catch (e: NameNotFoundException) {
        false
    }
}

fun Application.usesGooglePlayServices(): Boolean {
    // Only show GMS indicator for these specific messaging apps
    val messagingApps = listOf(
        "com.discord",
        "com.facebook.mlite", 
        "com.facebook.orca",
        "com.instagram.android",
        "com.Slack",
        "com.skype.raider",
        "com.snapchat.android", 
        "com.whatsapp",
        "com.whatsapp.w4b"
    )
    
    // Return true only if this is one of the specified messaging apps
    return messagingApps.contains(packageID)
}



/**
 * The app's icon drawn into a [sizePx] x [sizePx] bitmap, the size it is shown at, cut to a circle. Null if the app is
 * not installed or its icon cannot be drawn.
 */
fun Application.getApplicationIcon(
    packageManager: PackageManager,
    tintColor: Int,
    useDynamicIcon: Boolean = false,
    sizePx: Int
): Bitmap? {
    return try {
        val appInfo = toApplicationInfo(packageManager) ?: return null
        val icon = packageManager.getApplicationIcon(appInfo)

        if (!useDynamicIcon) return icon.toIconBitmap(sizePx)
        // The app's own monochrome layer, else one made from its icon as Launcher3 does
        val monochrome = (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && icon is AdaptiveIconDrawable) icon.monochrome else null)
            ?: MonochromeIconFactory.create(icon, (sizePx * THEMED_ICON_ZOOM).roundToInt())?.let { BitmapDrawable(null, it) }
        when {
            monochrome != null -> applyTint(monochrome, tintColor).toIconBitmap(sizePx, zoom = THEMED_ICON_ZOOM)
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && icon is AdaptiveIconDrawable ->
                icon.foreground?.toIconBitmap(sizePx) ?: icon.toIconBitmap(sizePx, cutToCircle = false)
            else -> icon.toIconBitmap(sizePx)
        }
    } catch (e: NameNotFoundException) {
        Logger.error("Package not found for icon loading: ${packageID}")
        null
    } catch (e: OutOfMemoryError) {
        Logger.error("Out of memory loading icon for: ${packageID}")
        null
    } catch (e: Exception) {
        Logger.error("Failed to load icon for ${packageID}: ${e.message}", e)
        null
    }
}

/** A themed icon's symbol sits in the middle of a mostly empty layer: drawn this much larger it fills its circle better */
private const val THEMED_ICON_ZOOM = 1.4f

/**
 * Draws this into a new [size] x [size] bitmap: scaled so its shorter side fills it, centred, and cut to a circle unless
 * it is round already. [zoom] draws it larger, cut at the edges.
 */
private fun Drawable.toIconBitmap(size: Int, cutToCircle: Boolean = true, zoom: Float = 1f): Bitmap {
    val output = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(output)
    val width = intrinsicWidth
    val height = intrinsicHeight
    if (width > 0 && height > 0) {
        val scale = size.toFloat() * zoom / minOf(width, height)
        val scaledWidth = (width * scale).roundToInt()
        val scaledHeight = (height * scale).roundToInt()
        val left = (size - scaledWidth) / 2
        val top = (size - scaledHeight) / 2
        setBounds(left, top, left + scaledWidth, top + scaledHeight)
    } else {
        val inset = ((size - size * zoom) / 2).roundToInt()
        setBounds(inset, inset, size - inset, size - inset)
    }
    draw(canvas)

    if (cutToCircle && !isAlreadyCircular()) {
        // Keeps the pixels inside the circle
        val paint = Paint().apply {
            isAntiAlias = true
            xfermode = PorterDuffXfermode(PorterDuff.Mode.DST_IN)
        }
        canvas.drawCircle(size / 2f, size / 2f, size / 2f, paint)
    }
    return output
}

private fun Drawable.isAlreadyCircular(): Boolean {
    return when (this) {
        is ShapeDrawable -> this.shape is OvalShape
        is BitmapDrawable -> {
            val bitmap = this.bitmap
            if (bitmap.width != bitmap.height) return false
            val radius = bitmap.width / 2
            val centerPixel = bitmap.getPixel(radius, radius)
            val topLeftPixel = bitmap.getPixel(0, 0)
            val bottomRightPixel = bitmap.getPixel(bitmap.width - 1, bitmap.height - 1)
            (centerPixel ushr 24 != 0) && (topLeftPixel ushr 24 == 0) && (bottomRightPixel ushr 24 == 0)
        }
        else -> false
    }
}

private fun applyTint(drawable: Drawable, color: Int): Drawable {
    val wrappedDrawable = DrawableCompat.wrap(drawable)
    DrawableCompat.setTint(wrappedDrawable, color)
    return wrappedDrawable
}

fun Application.toPackageInfo(packageManager: PackageManager): PackageInfo? {
    return try {
        packageManager.getPackageInfo(packageID, PackageManager.GET_PERMISSIONS)
    } catch (e: NameNotFoundException) {
        null
    }
}

/** A permission an app asks for: Android's words for it, its name, and whether the app has it. */
data class AppPermission(val label: String, val name: String, val isGranted: Boolean)

/** The permissions the app asks for, those it has first. Null when it is not installed. */
fun Application.getPermissions(packageManager: PackageManager): List<AppPermission>? {
    return try {
        val packageInfo = packageManager.getPackageInfo(this.packageID, PackageManager.GET_PERMISSIONS)
        val flags = packageInfo.requestedPermissionsFlags

        packageInfo.requestedPermissions.orEmpty().mapIndexedNotNull { index, permission ->
            try {
                val label = packageManager.getPermissionInfo(permission, 0).loadLabel(packageManager).toString()
                AppPermission(
                    label = label.replaceFirstChar { it.uppercase() },
                    name = permission.removePrefix("android.permission."),
                    isGranted = ((flags?.getOrNull(index) ?: 0) and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                )
            } catch (e: NameNotFoundException) {
                null
            }
        }.sortedWith(compareBy({ !it.isGranted }, { it.label }))
    } catch (e: NameNotFoundException) {
        null
    }
}

fun Context.uidToApplication(uid: Int): Application? {
    return try {
        val packageManager = packageManager
        val packages = packageManager.getPackagesForUid(uid)
        Application(
            packageID = packages?.toList()?.first().toString(),
            uid = uid,
            systemApp = false
        )
    } catch (e: Exception) {
        Logger.debug(e) { "[Apps] No application for uid=$uid" }
        null
    }
}

fun Context.getAppNameFromPackage(packageId: String): String? {
    return try {
        val packageManager = packageManager
        val applicationInfo = packageManager.getApplicationInfo(packageId, 0)
        packageManager.getApplicationLabel(applicationInfo).toString()
    } catch (e: NameNotFoundException) {
        Logger.error("Package not found: $packageId")
        null
    }
}

/**
 * [packageName] as Android has it now: its uid, label and INTERNET permission, with [wifiDefault] and
 * [cellularDefault] as the access of a new app. Null if it is not installed.
 */
fun PackageManager.currentApplication(packageName: String, wifiDefault: Boolean, cellularDefault: Boolean): Application? {
    return try {
        val info = getApplicationInfo(packageName, 0)
        val application = Application(
            packageID = packageName,
            uid = info.uid,
            systemApp = info.isListedAsSystem(),
            internetAccess = wifiDefault,
            cellularAccess = cellularDefault,
            displayName = getApplicationLabel(info).toString(),
            requiresNetwork = checkPermission(android.Manifest.permission.INTERNET, packageName) == PackageManager.PERMISSION_GRANTED
        )
        application.copy(usesGooglePlayServices = application.usesGooglePlayServices())
    } catch (e: NameNotFoundException) {
        Logger.debug { "[Pkg] $packageName is not installed: ${e.message}" }
        null
    }
}

/**
 * Package -> uid of every package installed for this user, the only ones that can run here. Null if Android's
 * answer looks incomplete (it lacks Athena itself), so no caller acts on a partial list.
 */
fun PackageManager.installedPackageUids(): Map<String, Int>? = packageUids(0)

/**
 * Package -> uid of every package Android keeps for this user: the installed ones, plus apps uninstalled with
 * `pm uninstall -k`, archived apps and apps installed only for another user. Those keep their uid, so no other app
 * can get it. Null if the answer looks incomplete.
 */
fun PackageManager.keptPackageUids(): Map<String, Int>? = packageUids(PackageManager.MATCH_UNINSTALLED_PACKAGES)

private fun PackageManager.packageUids(flags: Int): Map<String, Int>? {
    return try {
        getInstalledApplications(flags).packageUids()
    } catch (e: Exception) {
        Logger.error("Failed to read the installed packages: ${e.message}", e)
        null
    }
}

/**
 * Wi-Fi to cellular access (true = allowed) of this app while it has no row: a row is saved when Athena first sees an
 * app, until then a new app follows "Block Wi-Fi by default" and "Block Cellular by default" as they are now. System
 * apps, apps not installed for this user and Athena itself are allowed.
 */
fun ApplicationInfo.accessWithoutRow(settings: Settings): Pair<Boolean, Boolean> = when {
    flags and ApplicationInfo.FLAG_SYSTEM != 0 -> true to true
    flags and ApplicationInfo.FLAG_INSTALLED == 0 -> true to true
    packageName == BuildConfig.APPLICATION_ID -> true to true
    else -> settings.wiFiDefault to settings.cellularDefault
}

/**
 * The apps of [this] list that have no row in [stored] and that the defaults block on Wi-Fi or cellular, see
 * [accessWithoutRow], with the access they get. Empty when both defaults allow.
 */
fun List<ApplicationInfo>.blockedWithoutRow(stored: Set<String>, settings: Settings): List<AccessRow> {
    if (settings.wiFiDefault && settings.cellularDefault) return emptyList()
    return mapNotNull { info ->
        if (info.packageName in stored) return@mapNotNull null
        val (wifi, cellular) = info.accessWithoutRow(settings)
        if (wifi && cellular) null else AccessRow(info.packageName, info.uid, wifi, cellular)
    }
}

/** Package -> uid of [this] list, null if it looks incomplete (it lacks Athena itself). */
fun List<ApplicationInfo>.packageUids(): Map<String, Int>? =
    associate { it.packageName to it.uid }.takeIf { BuildConfig.APPLICATION_ID in it }

/**
 * Brings the rows in line with the packages Android has now, see [com.kin.athena.domain.usecase.application.ReconcileApplications].
 * [by] names the caller, for the log. [kept] is the answer of [keptPackageUids] when the caller already has it.
 * Returns the uids that changed.
 */
suspend fun PackageManager.reconcileApplications(
    applicationUseCases: ApplicationUseCases,
    by: String,
    kept: Map<String, Int>? = keptPackageUids()
): List<UidChange> {
    val startedAt = SystemClock.uptimeMillis()
    val known = kept ?: return emptyList<UidChange>().also {
        Logger.warn("Package list incomplete, applications not reconciled ($by)")
    }
    return applicationUseCases.reconcileApplications.execute(known, askAgain = { keptPackageUids() }).fold(
        ifSuccess = { result ->
            Logger.debug {
                "[Pkg] Reconciled in ${SystemClock.uptimeMillis() - startedAt} ms by=$by: " +
                    "uidChanged=${result.uidChanged.joinToString { "${it.packageID}:${it.oldUid}->${it.newUid}" }.ifEmpty { "none" }} " +
                    "removed=${result.removed.joinToString().ifEmpty { "none" }}"
            }
            result.uidChanged
        },
        ifFailure = {
            Logger.error("Failed to reconcile applications ($by): ${it.message}")
            emptyList()
        }
    )
}

/**
 * After an update of [packageName]: saves its new label and INTERNET permission. Its access, pin and VPN bypass stay
 * as they are, and its uid cannot change. [by] names the receiver, for the log. Returns the app's row, null if it has none.
 */
suspend fun PackageManager.refreshUpdatedApplication(packageName: String, applicationUseCases: ApplicationUseCases, by: String): Application? {
    // The access defaults only apply to a new row, an update keeps the row's own
    val current = currentApplication(packageName, wifiDefault = true, cellularDefault = true) ?: return null
    return applicationUseCases.handlePackageChange.execute(PackageChange.Updated(current)).fold(
        ifSuccess = { row ->
            Logger.debug {
                "[Pkg] Updated $packageName uid=${current.uid} label=${current.displayName} by=$by row=" +
                    (row?.let { "kept wifi=${it.internetAccess} cell=${it.cellularAccess} pinned=${it.isPinned} bypass=${it.bypassVpn}" } ?: "none")
            }
            row
        },
        ifFailure = {
            Logger.error("Failed to refresh application $packageName: ${it.message}")
            null
        }
    )
}

/** A system app the list hides by default: everything with FLAG_SYSTEM except the apps people use like their own. */
fun ApplicationInfo.isListedAsSystem(): Boolean =
    flags and ApplicationInfo.FLAG_SYSTEM != 0 && packageName !in VisibleSystemApps.PACKAGES

/**
 * The package that installed [packageName], or null when it is not known or the app is gone: Android throws for an app
 * uninstalled a moment ago, as one whose details are open.
 */
fun PackageManager.installerOf(packageName: String): String? = try {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        getInstallSourceInfo(packageName).installingPackageName
    } else {
        @Suppress("DEPRECATION")
        getInstallerPackageName(packageName)
    }
} catch (e: NameNotFoundException) {
    null
} catch (e: IllegalArgumentException) {
    null
}
