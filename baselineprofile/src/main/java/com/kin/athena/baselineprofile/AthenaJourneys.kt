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

package com.kin.athena.baselineprofile

import androidx.benchmark.macro.MacrobenchmarkScope
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Direction
import androidx.test.uiautomator.StaleObjectException
import androidx.test.uiautomator.Until

const val PACKAGE_NAME = "com.kin.athena"

private const val WAIT_MS = 10_000L

/** Waits until the app list shows rows; on a first start this closes the first-start help first. */
fun MacrobenchmarkScope.waitForAppList() {
    device.wait(Until.hasObject(By.pkg(PACKAGE_NAME).depth(0)), WAIT_MS)
    closeFirstStartHelp()
    device.wait(Until.hasObject(By.scrollable(true)), WAIT_MS)
    device.waitForIdle()
}

/**
 * The first-start help covers the list until its shield is tapped, which opens the firewall method choice; Back
 * closes that without starting the firewall.
 */
private fun MacrobenchmarkScope.closeFirstStartHelp() {
    val help = device.wait(Until.findObject(By.textContains("security icon")), 3_000) ?: return
    // The shield sits left of the hint, in the cutout
    val bounds = help.visibleBounds
    device.click(bounds.left - bounds.height(), bounds.centerY())
    device.waitForIdle()
    device.pressBack()
    device.waitForIdle()
}

/** Flings the app list down and back up, so rows and their icons are composed and drawn. */
fun MacrobenchmarkScope.scrollAppList() {
    repeat(2) { flingAppList(Direction.DOWN) }
    repeat(2) { flingAppList(Direction.UP) }
}

/** The list is looked up again for every gesture: it is replaced when its rows change. */
private fun MacrobenchmarkScope.flingAppList(direction: Direction) {
    val list = device.wait(Until.findObject(By.scrollable(true)), WAIT_MS) ?: return
    try {
        // Keep the gestures away from the system navigation area
        list.setGestureMargin(device.displayWidth / 5)
        list.fling(direction)
    } catch (e: StaleObjectException) {
        return
    }
    device.waitForIdle()
}

/** Opens Settings from the app bar and goes back to the list. */
fun MacrobenchmarkScope.openSettingsAndBack() {
    val list = device.wait(Until.findObject(By.scrollable(true)), WAIT_MS) ?: return
    val listTop = list.visibleBounds.top
    // The settings button is the right-most clickable in the app bar, above the list
    val button = device.findObjects(By.clickable(true))
        .filter { it.visibleBounds.bottom <= listTop }
        .maxByOrNull { it.visibleBounds.right } ?: return
    button.click()
    device.waitForIdle()
    device.pressBack()
    device.wait(Until.hasObject(By.scrollable(true)), WAIT_MS)
    device.waitForIdle()
}
