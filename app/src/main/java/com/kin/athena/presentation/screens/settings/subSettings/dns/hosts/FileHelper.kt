/* Copyright (C) 2024 Charles Lombardo <clombardo169@gmail.com>
 *
 * Derived from DNS66:
 * Copyright (C) 2016 - 2019 Julian Andres Klode <jak@jak-linux.org>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */


package com.kin.athena.presentation.screens.settings.subSettings.dns.hosts

import android.net.Uri
import com.kin.athena.App.Companion.applicationContext
import com.kin.athena.core.logging.Logger
import java.io.Closeable
import java.io.File
import java.io.FileDescriptor
import java.io.FileNotFoundException
import java.io.FileReader
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.io.UnsupportedEncodingException
import java.net.URLEncoder

object FileHelper{

    @Throws(IOException::class)
    fun openRead(filename: String?): InputStream? =
        try {
            applicationContext.openFileInput(filename)
        } catch (e: FileNotFoundException) {
            Logger.debug { "[Blocklist] No file $filename yet" }
            null
        }


    fun getItemFile(item: HostFile): File? =
        if (item.isDownloadable()) {
            try {
                File(
                    applicationContext.filesDir,  // Use internal storage instead of external
                    URLEncoder.encode(item.data, "UTF-8"),
                )
            } catch (e: UnsupportedEncodingException) {
                Logger.error("getItemFile: File failed to decode", e)
                null
            }
        } else {
            null
        }

    /**
     * Moves the download of [from], with its recorded hash and ETag, to the list at [to], so the list keeps blocking
     * under its new address. False when there is nothing to move or [to] already has a download.
     */
    fun moveItemFile(from: HostFile, to: HostFile): Boolean {
        val source = getItemFile(from)?.takeIf { it.exists() } ?: return false
        val target = getItemFile(to)?.takeIf { !it.exists() } ?: return false
        if (!source.renameTo(target)) return false
        getItemHashFile(source).renameTo(getItemHashFile(target))
        getItemSourceFile(source).renameTo(getItemSourceFile(target))
        return true
    }

    /** Deletes the download of a list that is no longer saved, and its recorded hash. */
    fun deleteItemFile(item: HostFile) {
        val file = getItemFile(item) ?: return
        if (file.exists() && !file.delete()) Logger.debug { "[Blocklist] Cannot delete ${file.name}" }
        getItemHashFile(file).delete()
        getItemSourceFile(file).delete()
    }

    // The address a list was last downloaded from: a built-in list's can change on the Athena API
    private fun getItemSourceFile(file: File): File = File(file.path + ".source")

    /** The address [file] was last downloaded from, null when not recorded (downloaded before 1.81, or a custom list). */
    fun readItemSource(file: File): String? =
        try {
            getItemSourceFile(file).takeIf { it.exists() }?.readText()?.trim()?.takeIf { it.isNotEmpty() }
        } catch (e: IOException) {
            null
        }

    fun writeItemSource(file: File, source: String) {
        try {
            getItemSourceFile(file).writeText(source)
        } catch (e: IOException) {
            Logger.debug { "[Blocklist] Cannot record the source of ${file.name}: ${e.message}" }
        }
    }

    // A downloaded list's SHA-256, with the size and time of the file it was taken from, its number of rules and the
    // server's ETag for it
    private fun getItemHashFile(file: File): File = File(file.path + ".sha256")

    fun writeItemHash(file: File, hash: String, rules: Int, eTag: String? = null) {
        // An ETag is a quoted string; one with a space would break the record
        val tag = eTag?.takeIf { it.isNotEmpty() && it.none { c -> c.isWhitespace() } }?.let { " $it" } ?: ""
        try {
            getItemHashFile(file).writeText("$hash ${file.length()} ${file.lastModified()} $rules$tag")
        } catch (e: IOException) {
            Logger.debug(e) { "[Blocklist] Cannot record the hash of ${file.name}" }
        }
    }

    // The record of [file], or null when none was recorded or the file changed since. Older versions wrote no rule count
    // and no ETag.
    private fun readItemRecord(file: File): List<String>? {
        val parts = try {
            getItemHashFile(file).readText().split(' ')
        } catch (e: IOException) {
            return null
        }
        if (parts.size !in 3..5 || parts[1] != file.length().toString() || parts[2] != file.lastModified().toString()) {
            return null
        }
        return parts
    }

    /** The recorded SHA-256 of [file], or null when none was recorded or the file changed since. */
    fun readItemHash(file: File): String? = readItemRecord(file)?.get(0)

    /** The recorded number of rules in [file], or null when none was recorded or the file changed since. */
    fun readItemRuleCount(file: File): Int? = readItemRecord(file)?.getOrNull(3)?.toIntOrNull()

    /** The server's ETag for the download of [file], or null when it sent none or the file changed since. */
    fun readItemETag(file: File): String? = readItemRecord(file)?.getOrNull(4)

    fun openItemFile(host: HostFile): InputStreamReader? {
        return if (host.data.startsWith("content://")) {
            try {
                InputStreamReader(applicationContext.contentResolver.openInputStream(Uri.parse(host.data)))
            } catch (e: SecurityException) {
                Logger.error("openItemFile: Cannot open", e)
                throw FileNotFoundException("File noot found")
            }
        } else {
            val itemFile = getItemFile(host) ?: return null
            if (host.isDownloadable()) {
                InputStreamReader(
                    SingleWriterMultipleReaderFile(itemFile).openRead()
                )
            } else {
                FileReader(itemFile)
            }
        }
    }

    fun <T : Closeable?> closeOrWarn(fd: T, message: String): FileDescriptor? {
        try {
            fd?.close()
        } catch (e: java.lang.Exception) {
            Logger.error("closeOrWarn: $message", e)
        }

        return null
    }
}