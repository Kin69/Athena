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

import android.content.Context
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
import java.io.OutputStream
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


    @Throws(IOException::class)
    fun openWrite(filename: String): OutputStream {
        val out = applicationContext.getFileStreamPath(filename)

        out.renameTo(applicationContext.getFileStreamPath("$filename.bak"))
        return applicationContext.openFileOutput(filename, Context.MODE_PRIVATE)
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

    // A downloaded list's SHA-256, with the size and time of the file it was taken from and its number of rules
    private fun getItemHashFile(file: File): File = File(file.path + ".sha256")

    fun writeItemHash(file: File, hash: String, rules: Int) {
        try {
            getItemHashFile(file).writeText("$hash ${file.length()} ${file.lastModified()} $rules")
        } catch (e: IOException) {
            Logger.debug(e) { "[Blocklist] Cannot record the hash of ${file.name}" }
        }
    }

    // The record of [file], or null when none was recorded or the file changed since. Older versions wrote no rule count.
    private fun readItemRecord(file: File): List<String>? {
        val parts = try {
            getItemHashFile(file).readText().split(' ')
        } catch (e: IOException) {
            return null
        }
        if (parts.size !in 3..4 || parts[1] != file.length().toString() || parts[2] != file.lastModified().toString()) {
            return null
        }
        return parts
    }

    /** The recorded SHA-256 of [file], or null when none was recorded or the file changed since. */
    fun readItemHash(file: File): String? = readItemRecord(file)?.get(0)

    /** The recorded number of rules in [file], or null when none was recorded or the file changed since. */
    fun readItemRuleCount(file: File): Int? = readItemRecord(file)?.getOrNull(3)?.toIntOrNull()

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