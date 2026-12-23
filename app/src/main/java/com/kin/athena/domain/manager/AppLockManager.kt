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

package com.kin.athena.domain.manager

import com.kin.athena.core.logging.Logger
import com.kin.athena.domain.model.Settings
import com.kin.athena.domain.model.hasAppLock
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Whether the app lock must be passed before Athena shows anything. Kept for the whole process, so a new process (also
 * one Android started again after killing Athena in the background) starts locked. Main thread only.
 *
 * With "Lock on resume" the lock comes back when Athena really went to the background: its screen was stopped by Home,
 * recents, another app or the screen turning off. A screen Athena opened itself (the VPN, permission and battery
 * dialogs, a file picker, a Settings page, the share sheet) does not lock it, so the flow that opened it goes on.
 */
@Singleton
class AppLockManager @Inject constructor() {
    private var locked = true

    // Athena started an activity that has not covered its screen yet, or one that covers it now
    private var ownActivityStarting = false
    private var ownActivityShown = false

    fun isLocked(settings: Settings): Boolean = locked && settings.hasAppLock()

    /** A new start of the app, not the re-creation of its screen after a rotation or after the process died. */
    fun onAppOpened() {
        locked = true
    }

    /** The lock was passed, or there is none: a screen other than the lock screen is shown. */
    fun unlock() {
        if (locked) Logger.debug { "[UI] App lock passed" }
        locked = false
    }

    /** Right before the app starts an activity, and [onActivityStartFailed] when that throws. */
    fun onStartingActivity() {
        ownActivityStarting = true
    }

    fun onActivityStartFailed() {
        ownActivityStarting = false
    }

    // An activity started while the screen was not resumed, from a result for example, covers it at the next pause
    fun onPause() {
        ownActivityShown = ownActivityStarting
        ownActivityStarting = false
    }

    fun onResume() {
        ownActivityShown = false
    }

    /**
     * The app's screen was stopped. Returns whether it is locked now. [screenOn] is false when the screen turned off,
     * which locks also while a screen the app opened is shown.
     */
    fun onStop(settings: Settings, changingConfigurations: Boolean, screenOn: Boolean): Boolean {
        if (changingConfigurations || !settings.hasAppLock() || !settings.lockImmediately) return false
        if (ownActivityShown && screenOn) {
            Logger.debug { "[UI] App lock kept open: stopped by a screen the app opened" }
            return false
        }
        if (!locked) Logger.debug { "[UI] App locked: the app went to the background screenOn=$screenOn" }
        locked = true
        return true
    }
}
