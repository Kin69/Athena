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

package com.kin.athena.data.remote

import com.kin.athena.core.logging.Logger
import com.kin.athena.core.utils.Error
import com.kin.athena.core.utils.Result
import javax.inject.Inject
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.concurrent.TimeUnit
import javax.inject.Singleton

/** The license server's API: one form POST, answered with JSON. */
class LicenseApi {
    /** The form POST api/licenses.php; throws [IOException] on network errors and [LicenseHttpException] on non-2xx. */
    suspend fun verifyLicense(action: String = "verify", key: String): LicenseResponse = withContext(Dispatchers.IO) {
        val body = "action=${formEncode(action)}&key=${formEncode(key)}".toByteArray(Charsets.UTF_8)
        val connection = URL(BASE_URL + "api/licenses.php").openConnection() as HttpURLConnection
        try {
            connection.apply {
                requestMethod = "POST"
                connectTimeout = TIMEOUT_MILLIS
                readTimeout = TIMEOUT_MILLIS
                doOutput = true
                setFixedLengthStreamingMode(body.size)
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                setRequestProperty("User-Agent", USER_AGENT)
            }
            connection.outputStream.use { it.write(body) }
            val code = connection.responseCode
            if (code !in 200..299) throw LicenseHttpException(code, connection.responseMessage.orEmpty())
            val text = connection.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
            json.decodeFromString<LicenseResponse>(text)
        } finally {
            connection.disconnect()
        }
    }

    private companion object {
        const val BASE_URL = "https://admin.easyapps.me/"
        val TIMEOUT_MILLIS = TimeUnit.SECONDS.toMillis(30).toInt()

        // What the request sent through OkHttp before, so the server and its proxy see the same request
        const val USER_AGENT = "okhttp/4.12.0"

        // Missing or null fields read as the defaults below, unknown fields are skipped
        val json = Json {
            ignoreUnknownKeys = true
            coerceInputValues = true
            isLenient = true
        }

        /** Form encoding as OkHttp's FormBody did it: URLEncoder's, but a space as %20. */
        fun formEncode(value: String): String = URLEncoder.encode(value, "UTF-8").replace("+", "%20")
    }
}

/** A non-2xx answer of the license server, with the status line's code and reason. */
class LicenseHttpException(val code: Int, reason: String) : IOException("HTTP $code $reason")


@Serializable
data class LicenseResponse(
    val success: Boolean = false,
    val error: String? = null,
    val valid: Boolean? = null,
    val license: LicenseData? = null
)

@Serializable
data class LicenseData(
    val type: String? = null,
    val status: String? = null,
    val expires_at: String? = null,
    val activations: ActivationData? = null
)

@Serializable
data class ActivationData(
    val max: String? = null,
    val current: Int = 0
)


class LicenseRepositoryImpl @Inject constructor(
    private val api: LicenseApi
) : LicenseRepository {
    override suspend fun verifyLicense(key: String): LicenseResponse {
        return try {
            api.verifyLicense(key = key)
        } catch (e: CancellationException) {
            throw e
        } catch (e: LicenseHttpException) {
            Logger.error("HTTP error verifying license: ${e.code} - ${e.message}")
            LicenseResponse(
                success = false,
                error = "Server error: ${e.code} - ${e.message}",
                valid = false,
                license = null
            )
        } catch (e: IOException) {
            Logger.error("Network error verifying license: ${e.message}")
            LicenseResponse(
                success = false,
                error = "Network error: ${e.message}",
                valid = false,
                license = null
            )
        } catch (e: Exception) {
            Logger.error("Unexpected error verifying license: ${e.message}")
            LicenseResponse(
                success = false,
                error = "Unexpected error: ${e.message}",
                valid = false,
                license = null
            )
        }
    }
}

@Module
@InstallIn(SingletonComponent::class)
object NetworkModule {
    @Provides
    @Singleton
    fun provideLicenseApi(): LicenseApi {
        return LicenseApi()
    }

    @Provides
    @Singleton
    fun provideLicenseRepository(api: LicenseApi): LicenseRepository {
        return LicenseRepositoryImpl(api)
    }

    @Provides
    @Singleton
    fun provideVerifyLicenseUseCase(repository: LicenseRepository): VerifyLicenseUseCase {
        return VerifyLicenseUseCase(repository)
    }
}

interface LicenseRepository {
    suspend fun verifyLicense(key: String): LicenseResponse
}

class VerifyLicenseUseCase @Inject constructor(
    private val repository: LicenseRepository
) {
    suspend operator fun invoke(key: String): Result<LicenseResponse, Error> {
        return try {
            Result.Success(repository.verifyLicense(key))
        } catch (e: Exception) {
            Result.Failure(Error.ServerError(e.message ?: "Error while verifying license"))
        }
    }
}