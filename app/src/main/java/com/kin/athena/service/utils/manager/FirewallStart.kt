/*
 * Copyright (C) 2026 Vexzure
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

package com.kin.athena.service.utils.manager

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.provider.Settings
import androidx.core.content.ContextCompat
import com.kin.athena.core.logging.Logger
import com.kin.athena.service.vpn.network.util.NetworkConstants

/**
 * Who started the firewall. [foreground]: the start comes from a broadcast receiver in the background (boot, app
 * update), so the service is started with startForegroundService at once and calls startForeground first thing. A
 * plain startService is refused there on Android 8-11 (no boot allowlist) and after the receiver window on 12+.
 */
enum class StartSource(val tag: String, val foreground: Boolean) {
    USER("user", false),
    BOOT("boot", true),
    UPDATE("update", true),
    ALWAYS_ON("always-on", false),
    STICKY("sticky", false);

    companion object {
        fun of(tag: String?): StartSource = entries.firstOrNull { it.tag == tag } ?: USER
    }
}

object FirewallStart {
    private const val PREFS = "firewall_state"
    private const val KEY_SHOULD_RUN = "should_run"
    private const val ALWAYS_ON_VPN_APP = "always_on_vpn_app"

    /**
     * Whether the firewall should be running: true once it was started (by the user, at boot, by Always-on), false
     * after the user turned it off or the VPN was revoked. An app update and a sticky restart only bring it back when
     * it is true. Unknown (never written, e.g. the first update from an older version) counts as off.
     */
    fun shouldRun(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_SHOULD_RUN, false)

    fun setShouldRun(context: Context, value: Boolean) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getBoolean(KEY_SHOULD_RUN, !value) == value) return
        Logger.debug { "[Fw] shouldRun=$value by ${Logger.caller()}" }
        prefs.edit().putBoolean(KEY_SHOULD_RUN, value).apply()
    }

    /**
     * True if Athena is the Always-on VPN app: the system then starts the VPN itself at unlock and after an update.
     * Null when Android does not let the app read the setting.
     */
    fun isAlwaysOnApp(context: Context): Boolean? = try {
        Settings.Secure.getString(context.contentResolver, ALWAYS_ON_VPN_APP) == context.packageName
    } catch (e: SecurityException) {
        Logger.debug { "[Fw] $ALWAYS_ON_VPN_APP is not readable: ${e.message}" }
        null
    } catch (e: RuntimeException) {
        Logger.debug(e) { "[Fw] Reading $ALWAYS_ON_VPN_APP failed" }
        null
    }

    /** VPN consent. prepare() throws while another app holds Always-on with lockdown. */
    fun hasVpnConsent(context: Context): Boolean = try {
        VpnService.prepare(context) == null
    } catch (e: IllegalStateException) {
        Logger.warn("VPN consent unavailable: ${e.message}")
        false
    }

    /**
     * Starts the service of [intent] for [source] and returns false if Android refused. A [StartSource.foreground]
     * source uses startForegroundService at once; any other tries a plain start first (no notification flicker) and
     * falls back to startForegroundService when Android refuses it in the background. With the fallback the service
     * must call startForeground: [NetworkConstants.EXTRA_START_FOREGROUND] tells it to.
     */
    fun startService(context: Context, intent: Intent, source: StartSource): Boolean {
        intent.putExtra(NetworkConstants.EXTRA_START_SOURCE, source.tag)
        if (!source.foreground) {
            try {
                val started = context.startService(intent) != null
                Logger.debug { "[Fw] startService(${intent.component?.shortClassName}) source=${source.tag} -> $started" }
                return started
            } catch (e: IllegalStateException) {
                // BackgroundServiceStartNotAllowedException on 12+ is an IllegalStateException too
                Logger.warn("Background start refused, starting ${intent.component?.shortClassName} in the foreground: ${e.message}")
            }
        }
        return try {
            intent.putExtra(NetworkConstants.EXTRA_START_FOREGROUND, true)
            ContextCompat.startForegroundService(context, intent)
            Logger.debug { "[Fw] startForegroundService(${intent.component?.shortClassName}) source=${source.tag}" }
            true
        } catch (e: IllegalStateException) {
            // ForegroundServiceStartNotAllowedException on 12+
            Logger.error("Failed to start ${intent.component?.shortClassName} (source=${source.tag}): ${e.message}", e)
            false
        } catch (e: SecurityException) {
            Logger.error("Failed to start ${intent.component?.shortClassName} (source=${source.tag}): ${e.message}", e)
            false
        }
    }
}
