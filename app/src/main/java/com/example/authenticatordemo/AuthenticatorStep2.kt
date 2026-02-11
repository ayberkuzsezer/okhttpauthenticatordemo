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
 * Step 2: Step 1 + Guard #2 (priorResponse chain limit).
 *
 * ADDED:
 *   if (countPriorResponses(response) >= MAX_RETRY_COUNT) return null
 *
 * STILL MISSING:
 *   - Guard #3: Mutex (concurrent refresh prevention)
 *   - Guard #4: Pre-lock check (optimization)
 *
 * Effect: Retries are now bounded at MAX_RETRY_COUNT.
 * Remaining problem: Parallel requests each perform their own refresh call
 * because there is no synchronization.
 */
class AuthenticatorStep2(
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
        println("  [Step2] #$callIndex 401 on $requestPath, token=$failedToken")

        // ✅ GUARD #1: Skip refresh endpoint
        if (requestPath.contains("/auth/refresh")) {
            println("  [Step2] skip refresh endpoint -> return null")
            return null
        }

        // ✅ GUARD #2: priorResponse chain limit (NEW)
        val priorCount = countPriorResponses(response)
        if (priorCount >= MAX_RETRY_COUNT) {
            println("  [Step2] max retries ($priorCount) -> give up")
            return null
        }

        // ❌ No mutex
        // ❌ No pre-check

        val count = _refreshCallCount.incrementAndGet()
        println("  [Step2] refresh #$count ...")
        val newToken = performRefresh()

        return if (newToken != null) {
            tokenStorage.accessToken = newToken
            println("  [Step2] refresh #$count OK -> $newToken")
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

    private fun countPriorResponses(response: Response): Int {
        var count = 0;
        var prior = response.priorResponse
        while (prior != null) {
            count++; prior = prior.priorResponse
        }
        return count
    }

    private fun rebuildRequest(original: Request, token: String): Request =
        original.newBuilder().header("Authorization", "Bearer $token").build().also {
            println("  [Auth] retry path: ${it.url.encodedPath} token: ${it.headers["Authorization"]}")
        }

    companion object {
        const val MAX_RETRY_COUNT = 3
    }
}
