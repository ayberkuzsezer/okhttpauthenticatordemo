package com.example.authenticatordemo

import okhttp3.Authenticator
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.Route
import java.util.concurrent.atomic.AtomicInteger

/**
 * Intentionally broken Authenticator — used to demonstrate infinite loops.
 *
 * Known issues (INTENTIONAL):
 * 1) Refresh endpoint is NOT excluded
 * 2) No priorResponse retry limit
 * 3) Refresh call uses the SAME OkHttpClient
 */
class AuthenticatorStep0(
    private val tokenStorage: TokenStorage,
    private val clientProvider: () -> OkHttpClient,
    private val baseUrlProvider: () -> String,
) : Authenticator {

    private val authenticateCallCounter = AtomicInteger(0)

    private val _refreshCallCount = AtomicInteger(0)
    val refreshCallCount: Int get() = _refreshCallCount.get()

    val authenticateCallCount: Int
        get() = authenticateCallCounter.get()

    override fun authenticate(route: Route?, response: Response): Request? {
        val callIndex = authenticateCallCounter.incrementAndGet()
        val failedToken = response.request.header("Authorization")?.removePrefix("Bearer ")?.trim()
        println("  [Step0] #$callIndex 401 on ${response.request.url.encodedPath}, token=$failedToken")

        val refreshRequest = buildRefreshRequest()

        return runCatching { executeRefresh(refreshRequest, response) }.getOrNull()
    }

    private fun buildRefreshRequest(): Request {
        val body = REFRESH_BODY
            .toRequestBody(JSON_MEDIA_TYPE)

        return Request.Builder()
            .url("${baseUrlProvider()}/auth/refresh")
            .post(body)
            .build()
    }

    private fun executeRefresh(
        refreshRequest: Request,
        originalResponse: Response
    ): Request? {
        val refreshResponse = clientProvider()
            .newCall(refreshRequest)
            .execute()

        val count = _refreshCallCount.incrementAndGet()
        println("  [Step0] refresh #$count ...")

        if (!refreshResponse.isSuccessful) return null

        val newToken = extractToken(refreshResponse.body?.string())
            ?: return null

        tokenStorage.accessToken = newToken

        println("  [Step0] refresh #$count OK -> $newToken")


        return originalResponse.request
            .newBuilder()
            .header("Authorization", "Bearer $newToken")
            .build().also {
                println("  [Auth] retry path: ${it.url.encodedPath} token: ${it.headers["Authorization"]}")
            }
    }

    private fun extractToken(json: String?): String? {
        if (json.isNullOrBlank()) return null
        return ACCESS_TOKEN_REGEX
            .find(json)
            ?.groupValues
            ?.get(1)
    }

    companion object {
        private val JSON_MEDIA_TYPE = "application/json".toMediaType()
        private const val REFRESH_BODY = """{"refresh_token":"x"}"""
        private val ACCESS_TOKEN_REGEX =
            """"access_token"\s*:\s*"([^"]+)"""".toRegex()
    }
}