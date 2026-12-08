/* Copyright (C) 2024 Charles Lombardo <clombardo169@gmail.com>
 *
 * Derived from DNS66:
 * Copyright (C) 2017 Julian Andres Klode <jak@jak-linux.org>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

package com.kin.athena.presentation.screens.settings.subSettings.dns.hosts

import android.content.Context
import android.content.Intent
import android.net.Uri
import com.kin.athena.R
import com.kin.athena.core.logging.Logger
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.MalformedURLException
import java.net.SocketTimeoutException
import java.net.URL
import java.security.MessageDigest
import java.util.Date
import javax.net.ssl.HttpsURLConnection

/** A download that is not the list, so the last copy of the list is kept. The message is shown as the list's error. */
class RejectedDownloadException(message: String) : IOException(message)

class RuleDatabaseItemUpdate(
    private val context: Context,
    private val worker: RuleDatabaseUpdateWorker,
    private val item: HostFile,
) {
    companion object {
        private const val CONNECT_TIMEOUT_MILLIS = 3000
        private const val READ_TIMEOUT_MILLIS = 10000

        // The start of a download searched for a web page
        private const val HTML_SNIFF_CHARS = 1024

        // A list with no rule at all is an error page or an empty file. Lists of a few names are fine.
        private const val MIN_RULES = 1

        // A list that had this many rules and drops below a tenth of them is a broken download, not a cleanup
        private const val DROP_CHECK_MIN_RULES = 1000
        private const val DROP_CHECK_DIVISOR = 10
    }

    private lateinit var url: URL
    private var file: File? = null

    fun shouldDownload(): Boolean {
        if (item.data.startsWith("content://")) {
            return true
        }

        file = FileHelper.getItemFile(item)
        if (file == null || !item.isDownloadable()) {
            Logger.debug { "[Blocklist] ${item.title}: not downloadable, file=${file != null}" }
            return false
        }

        try {
            url = URL(item.data)
        } catch (e: MalformedURLException) {
            Logger.debug(e) { "[Blocklist] ${item.title}: invalid URL ${item.data}" }
            worker.addError(item, context.getString(R.string.rule_invalid_url, item.data))
            return false
        }

        // Android blocks cleartext traffic, and a list sent in the clear could be changed on the way
        if (url.protocol != "https") {
            worker.addError(item, context.getString(R.string.rule_https_only))
            return false
        }

        return true
    }

    fun run() {
        if (item.data.startsWith("content://")) {
            try {
                val uri = parseUri(item.data)
                context.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                )

                context.contentResolver.openInputStream(uri)?.close()
                Logger.info("Permission granted for content URI: ${item.title}")
            } catch (e: SecurityException) {
                Logger.error("Permission denied for ${item.title}", e)
                worker.addError(item, context.getString(R.string.rule_permission_denied))
            } catch (e: FileNotFoundException) {
                Logger.error("File not found: ${item.title}", e)
                worker.addError(item, context.getString(R.string.rule_file_not_found))
            } catch (e: Exception) {
                Logger.error("Error for ${item.title}: ${e.localizedMessage}", e)
                worker.addError(item, context.getString(R.string.rule_unknown_error, e.localizedMessage))
            }
            return
        }

        val singleWriterMultipleReaderFile = SingleWriterMultipleReaderFile(file!!)
        var connection: HttpURLConnection? = null
        worker.addBegin(item)
        val startedAt = System.currentTimeMillis()
        try {
            connection = getHttpURLConnection(file!!, singleWriterMultipleReaderFile, url)

            if (!validateResponse(connection)) {
                // Handle 304 Not Modified as success (file already up to date)
                if (connection.responseCode == 304) {
                    Logger.info("${item.title}: Already up to date (304)")
                    worker.addDone(item)
                }
                return
            }
            downloadFile(file!!, singleWriterMultipleReaderFile, connection)
            Logger.info("${item.title}: Download completed successfully")
            Logger.debug { "[Blocklist] ${item.title}: ${file?.length()} bytes in ${System.currentTimeMillis() - startedAt} ms" }
            worker.addDone(item)
        } catch (e: SocketTimeoutException) {
            Logger.warn("${item.title}: Connection timeout")
            worker.addError(item, context.getString(R.string.rule_timeout))
        } catch (e: RejectedDownloadException) {
            Logger.warn("${item.title}: Download rejected, keeping the last copy - ${e.message}")
            worker.addError(item, e.message ?: "")
        } catch (e: Exception) {
            // Any error fails this list only, and its last download keeps blocking
            Logger.error("${item.title}: Download failed - ${e.message}", e)
            worker.addError(item, context.getString(R.string.rule_unknown_error, e.toString()))
        } finally {
            connection?.disconnect()
        }
    }

    fun parseUri(uri: String): Uri = Uri.parse(uri)

    @Throws(IOException::class)
    fun getHttpURLConnection(
        file: File,
        singleWriterMultipleReaderFile: SingleWriterMultipleReaderFile,
        url: URL
    ): HttpURLConnection {
        val connection = internalOpenHttpConnection(url)
        connection.apply {
            instanceFollowRedirects = true
            connectTimeout = CONNECT_TIMEOUT_MILLIS
            readTimeout = READ_TIMEOUT_MILLIS
        }

        try {
            singleWriterMultipleReaderFile.openRead().close()
            connection.ifModifiedSince = file.lastModified()
            // Servers without Last-Modified, such as raw.githubusercontent.com, answer "not modified" to the ETag only
            FileHelper.readItemETag(file)?.let { connection.setRequestProperty("If-None-Match", it) }
        } catch (e: IOException) {
            Logger.debug { "[Blocklist] ${item.title}: no local copy yet, full download (${e.message})" }
        }

        connection.connect()
        return connection
    }

    @Throws(IOException::class)
    fun internalOpenHttpConnection(url: URL): HttpURLConnection =
        url.openConnection() as? HttpsURLConnection ?: throw IOException("Not an https:// address: $url")

    @Throws(IOException::class)
    fun validateResponse(connection: HttpURLConnection): Boolean {
        val responseCode = connection.responseCode

        when (responseCode) {
            200 -> {
                Logger.debug("${item.title}: Server returned 200 OK")
                return true
            }
            304 -> {
                Logger.debug("${item.title}: Not modified (304)")
                return false
            }
            404 -> {
                Logger.warn("${item.title}: File not found (404) at ${item.data}")
                worker.addError(item, context.getString(R.string.rule_file_not_found))
                return false
            }
            else -> {
                Logger.warn("${item.title}: Server returned ${responseCode} ${connection.responseMessage}")
                worker.addError(
                    item,
                    context.resources.getString(R.string.rule_update_error) + responseCode + " " + connection.responseMessage
                )
                return false
            }
        }
    }

    @Throws(IOException::class)
    fun downloadFile(
        file: File,
        singleWriterMultipleReaderFile: SingleWriterMultipleReaderFile,
        connection: HttpURLConnection
    ) {
        // A captive portal, an error page or a site that moved answers with a web page
        if (connection.contentType?.contains("html", ignoreCase = true) == true) {
            throw RejectedDownloadException(context.getString(R.string.blocklist_error_web_page))
        }
        val inStream = connection.inputStream
        var outStream: FileOutputStream? = singleWriterMultipleReaderFile.startWrite()
        try {
            Logger.debug("${item.title}: Starting file download")
            val previousHash = FileHelper.readItemHash(file)
            val previousRules = previousRuleCount(file)
            val digest = MessageDigest.getInstance("SHA-256")
            val size = copyStream(inStream, outStream!!, digest)

            // A connection closed early without an error leaves a list cut off. With gzip the length is not known.
            val expectedSize = connection.contentLengthLong
            if (expectedSize >= 0 && connection.contentEncoding == null && size != expectedSize) {
                throw RejectedDownloadException(context.getString(R.string.rule_download_cut_off, size, expectedSize))
            }

            var rules = 0
            singleWriterMultipleReaderFile.finishWrite(outStream) { rules = checkList(it, previousRules) }
            outStream = null
            Logger.debug { "[Blocklist] ${item.title}: $rules rules, ${previousRules ?: "unknown"} before" }

            if (connection.lastModified == 0L || !file.setLastModified(connection.lastModified)) {
                Logger.debug("${item.title}: Could not set last modified timestamp")
            }
            // The rules are loaded again only when the content changed, not when the same bytes were downloaded again
            val hash = digest.digest().joinToString("") { "%02x".format(it) }
            FileHelper.writeItemHash(file, hash, rules, connection.getHeaderField("ETag"))
            Logger.debug { "[Blocklist] ${item.title}: content ${if (hash == previousHash) "unchanged" else "changed"}" }
        } finally {
            if (outStream != null) {
                singleWriterMultipleReaderFile.failWrite(outStream)
            }
        }
    }

    @Throws(IOException::class)
    fun copyStream(inStream: InputStream, outStream: OutputStream, digest: MessageDigest): Long {
        val buffer = ByteArray(65536) // 64KB buffer for faster downloads
        var size = 0L
        var rc = inStream.read(buffer)
        while (rc != -1) {
            outStream.write(buffer, 0, rc)
            digest.update(buffer, 0, rc)
            size += rc
            rc = inStream.read(buffer)
        }
        return size
    }

    /**
     * The number of rules in the downloaded [newFile], counted by the parser that loads them. Rejects a web page, a
     * file without rules and a sudden drop to under a tenth of [previousRules].
     */
    @Throws(IOException::class)
    fun checkList(newFile: File, previousRules: Int?): Int {
        val head = StringBuilder()
        val rules = countRules(newFile, head)
        if (looksLikeHtml(head)) {
            throw RejectedDownloadException(context.getString(R.string.blocklist_error_web_page))
        }
        if (rules < MIN_RULES) {
            throw RejectedDownloadException(context.getString(R.string.blocklist_error_no_domains))
        }
        if (previousRules != null && previousRules >= DROP_CHECK_MIN_RULES && rules < previousRules / DROP_CHECK_DIVISOR) {
            throw RejectedDownloadException(context.getString(R.string.rule_too_few_rules, rules, previousRules))
        }
        return rules
    }

    // No list format starts with '<', and "<html" in the first lines is a page even after a comment
    private fun looksLikeHtml(head: CharSequence): Boolean {
        val text = head.trimStart('\uFEFF', ' ', '\t', '\r', '\n').toString().lowercase()
        return text.startsWith("<") || text.contains("<!doctype html") || text.contains("<html")
    }

    // The rules in the current copy, from the record of its download or counted when an older version downloaded it
    private fun previousRuleCount(file: File): Int? {
        FileHelper.readItemRuleCount(file)?.let { return it }
        if (!file.exists()) return null
        return try {
            countRules(file)
        } catch (e: IOException) {
            Logger.debug(e) { "[Blocklist] ${item.title}: cannot count the rules of the current copy" }
            null
        }
    }

    // Read as RuleDatabase reads a list. The first lines go to [head].
    @Throws(IOException::class)
    private fun countRules(file: File, head: StringBuilder? = null): Int {
        var rules = 0
        BufferedReader(InputStreamReader(FileInputStream(file)), 65536).use { reader ->
            var line = reader.readLine()
            while (line != null) {
                if (head != null && head.length < HTML_SNIFF_CHARS) head.append(line).append('\n')
                if (BlocklistParser.parseLine(line) != null) rules++
                line = reader.readLine()
            }
        }
        return rules
    }
}