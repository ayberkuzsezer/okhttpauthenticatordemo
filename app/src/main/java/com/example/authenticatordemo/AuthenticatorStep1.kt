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
 * Step 1: BrokenTokenAuthenticator + Guard #1 (refresh endpoint exclusion).
 *
 * ADDED:
 *   if (requestPath.contains("/auth/refresh")) return null
 *
 * STILL MISSING:
 *   - Guard #2: priorResponse chain limit
 *   - Guard #3: Mutex (concurrent refresh prevention)
 *   - Guard #4: Pre-lock check (optimization)
 *
 * Effect: Fixes the infinite loop when refresh returns 401.
 * Remaining problem: If data endpoint always returns 401 and refresh always succeeds,
 * retries continue until OkHttp's internal 20-followup limit.
 */
class AuthenticatorStep1(
    private val tokenStorage: TokenStorage,
    private val clientProvider: () -> OkHttpClient,
    private val baseUrlProvider: () -> String,
) : Authenticator {

    private val _refreshCallCount = AtomicInteger(0)
    val refreshCallCount: Int get() = _refreshCallCount.get()

    private val _authenticateCallCount = AtomicInteger(0)

    override fun authenticate(route: Route?, response: Response): Request? {
        val callIndex = _authenticateCallCount.incrementAndGet()
        val requestPath = response.request.url.encodedPath
        val failedToken = response.request.header("Authorization")?.removePrefix("Bearer ")?.trim()
        println("  [Step1] #$callIndex 401 on $requestPath, token=$failedToken")

        // ✅ GUARD #1: Skip refresh endpoint (NEW)
        if (requestPath.contains("/auth/refresh")) {
            println("  [Step1] skip refresh endpoint -> return null")
            return null
        }

        val count = _refreshCallCount.incrementAndGet()
        println("  [Step1] refresh #$count ...")
        val newToken = performRefresh()

        return if (newToken != null) {
            tokenStorage.accessToken = newToken
            println("  [Step1] refresh #$count OK -> $newToken")
            rebuildRequest(response.request, newToken)
        } else {
            tokenStorage.logout()
            null
        }
    }

    private fun performRefresh(): String? {
        val body = """{"refresh_token":"${tokenStorage.refreshToken}"}"""
            .toRequestBody("application/json".toMediaType())
        val request = Request.Builder()
            .url("${baseUrlProvider()}/auth/refresh")
            .post(body)
            .build()
        return runCatching {
            val resp = clientProvider().newCall(request).execute()
            if (resp.isSuccessful) parseToken(resp.body?.string()) else null
        }.getOrNull()
    }

    private fun parseToken(json: String?): String? {
        if (json.isNullOrBlank()) return null
        return """"access_token"\s*:\s*"([^"]+)"""".toRegex().find(json)?.groupValues?.get(1)
    }

    private fun rebuildRequest(original: Request, token: String): Request =
        original.newBuilder().header("Authorization", "Bearer $token").build().also {
            println("  [Auth] retry path: ${it.url.encodedPath} token: ${it.headers["Authorization"]}")
        }
}
