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

package com.kin.athena.data.cache

import android.content.Context
import android.graphics.Bitmap
import android.util.LruCache
import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.extensions.getApplicationIcon
import com.kin.athena.domain.model.Application
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** An app's icon as [AppIconCache] has it */
sealed class AppIcon {
    data object Loading : AppIcon()

    /** The app is not installed or has no icon that can be drawn */
    data object Missing : AppIcon()

    data class Loaded(val bitmap: Bitmap) : AppIcon()
}

/**
 * The icons of installed apps for the UI (app list, details, logs), each drawn at the size it is shown at. Holds at most
 * [MAX_BYTES], least recently used out first, and is emptied by [clear] when Android trims the UI's memory: bitmap pixels
 * live in the native heap, and the VPN keeps this process alive long after the UI was left.
 */
class AppIconCache(private val context: Context) {

    /** How an icon is drawn: its size in pixels and, for themed icons, their tint */
    data class Request(val sizePx: Int, val useDynamicIcon: Boolean, val tintColor: Int) {
        val byteCount: Int get() = sizePx * sizePx * 4

        fun keyFor(packageID: String): String = "$packageID/$sizePx/" + if (useDynamicIcon) tintColor else "plain"
    }

    private val bitmaps = object : LruCache<String, Bitmap>(MAX_BYTES) {
        override fun sizeOf(key: String, value: Bitmap): Int = value.allocationByteCount
    }

    // Guarded by this: icons that could not be loaded, so their rows ask only once
    private val missing = HashSet<String>()

    // Changes on clear(), so loads and a prefetch started before it do not fill the cache again
    @Volatile
    private var generation = 0

    private val _cleared = MutableStateFlow(0)

    /** Changes when [clear] emptied the cache */
    val cleared: StateFlow<Int> = _cleared

    private val _removed = MutableStateFlow(0)

    /** Changes when the icons of a package were dropped ([remove]), so the rows showing them load them again */
    val removed: StateFlow<Int> = _removed

    // One icon at a time: a row and the prefetch that want the same icon load it once
    private val loadLock = Mutex()

    /** The icon if it is in the cache, without loading it; null if it is not */
    fun cached(packageID: String, request: Request): AppIcon? {
        val key = request.keyFor(packageID)
        bitmaps.get(key)?.let { return AppIcon.Loaded(it) }
        return synchronized(this) { if (key in missing) AppIcon.Missing else null }
    }

    /** The icon from the cache, or loaded off the main thread and kept */
    suspend fun load(application: Application, request: Request): AppIcon = loadLock.withLock {
        cached(application.packageID, request)?.let { return it }
        val startedIn = generation
        val bitmap = withContext(Dispatchers.IO) {
            application.getApplicationIcon(context.packageManager, request.tintColor, request.useDynamicIcon, request.sizePx)
        }
        synchronized(this) {
            if (startedIn == generation) {
                val key = request.keyFor(application.packageID)
                if (bitmap != null) bitmaps.put(key, bitmap) else missing.add(key)
            }
        }
        bitmap?.let { AppIcon.Loaded(it) } ?: AppIcon.Missing
    }

    /**
     * Loads the icons of [applications] in their order, ahead of their rows, until the cache is full or cleared: the
     * first [PREFETCH_AT_ONCE] at once, the rest more slowly so scrolling keeps the CPU.
     */
    suspend fun prefetch(applications: List<Application>, request: Request) {
        val startedIn = generation
        var loaded = 0
        for (application in applications) {
            if (startedIn != generation || bitmaps.size() + request.byteCount > bitmaps.maxSize()) break
            if (cached(application.packageID, request) != null) continue
            load(application, request)
            if (++loaded > PREFETCH_AT_ONCE) delay(PREFETCH_STEP_MS)
        }
        Logger.debug { "[UI] Icons prefetched loaded=$loaded of ${applications.size} cache=${bitmaps.size() / 1024} KB" }
    }

    /** Drops every icon of [packageID], after it was updated, removed or installed again */
    fun remove(packageID: String) {
        val prefix = "$packageID/"
        synchronized(this) {
            bitmaps.snapshot().keys.filter { it.startsWith(prefix) }.forEach { bitmaps.remove(it) }
            missing.removeAll { it.startsWith(prefix) }
        }
        _removed.update { it + 1 }
    }

    /** Drops every icon. Rows on screen keep the bitmaps they draw; returns the bytes the cache held */
    fun clear(): Int {
        val bytes = synchronized(this) {
            generation++
            missing.clear()
            bitmaps.size().also { bitmaps.evictAll() }
        }
        _cleared.update { it + 1 }
        return bytes
    }

    private companion object {
        // About 150 icons of the app list at 420 dpi, 90 at 560 dpi
        const val MAX_BYTES = 6 * 1024 * 1024
        const val PREFETCH_AT_ONCE = 15
        const val PREFETCH_STEP_MS = 30L
    }
}
