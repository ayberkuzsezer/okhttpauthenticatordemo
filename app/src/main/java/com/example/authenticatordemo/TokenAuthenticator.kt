package com.example.authenticatordemo

import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import okhttp3.Authenticator
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.Route
import java.util.concurrent.atomic.AtomicInteger

/**
 * Production-grade OkHttp Authenticator implementation.
 *
 * Protection mechanisms:
 * 1. Refresh endpoint exclusion — prevents infinite loop
 * 2. priorResponse chain limit  — prevents infinite retry
 * 3. Mutex + check-lock-recheck — prevents parallel refresh calls
 * 4. Separate refreshClient     — prevents recursive invocation
 * 5. null return + logout        — handles terminal failure
 */
class TokenAuthenticator(
    private val tokenStorage: TokenStorage,
    private val refreshClientProvider: () -> OkHttpClient,
    private val baseUrlProvider: () -> String,
) : Authenticator {

    private val mutex = Mutex()
    private val _refreshCallCount = AtomicInteger(0)
    val refreshCallCount: Int get() = _refreshCallCount.get()

    override fun authenticate(route: Route?, response: Response): Request? {
        val requestPath = response.request.url.encodedPath
        val failedTokenHeader =
            response.request.header("Authorization")?.removePrefix("Bearer ")?.trim()
        println("  [Auth] 401 on $requestPath, token=$failedTokenHeader (${Thread.currentThread().name})")

        // GUARD #1: Skip refresh endpoint
        if (requestPath.contains("/auth/refresh")) {
            println("  [Auth] skip refresh endpoint")
            return null
        }

        // GUARD #2: priorResponse chain limit
        val priorCount = countPriorResponses(response)
        if (priorCount >= MAX_RETRY_COUNT) {
            println("  [Auth] max retries ($priorCount) — give up")
            return null
        }

        // CHECK: Has another thread already refreshed the token?
        val currentToken = tokenStorage.accessToken
        if (currentToken != failedTokenHeader && currentToken.isNotEmpty()) {
            println("  [Auth] token already refreshed -> $currentToken")
            return rebuildRequestWithToken(response.request, currentToken)
        }

        // LOCK + DOUBLE-CHECK
        return runBlocking {
            mutex.withLock {
                val tokenAfterLock = tokenStorage.accessToken
                if (tokenAfterLock != failedTokenHeader && tokenAfterLock.isNotEmpty()) {
                    println("  [Auth] token refreshed while waiting -> $tokenAfterLock")
                    return@runBlocking rebuildRequestWithToken(response.request, tokenAfterLock)
                }

                val refreshCount = _refreshCallCount.incrementAndGet()
                println("  [Auth] refresh calling #$refreshCount ...")
                val newToken = performTokenRefresh()

                if (newToken != null) {
                    tokenStorage.accessToken = newToken
                    println("  [Auth] refresh #$refreshCount OK -> $newToken")
                    return@runBlocking rebuildRequestWithToken(response.request, newToken)
                } else {
                    tokenStorage.logout()
                    return@runBlocking null
                }
            }
        }
    }

    private fun performTokenRefresh(): String? {
        val url = "${baseUrlProvider()}/auth/refresh"
        val body = """{"refresh_token":"${tokenStorage.refreshToken}"}"""
            .toRequestBody("application/json".toMediaType())

        val request = Request.Builder()
            .url(url)
            .post(body)
            .build()

        return runCatching {
            getRefreshedToken(refreshClientProvider().newCall(request).execute())
        }.getOrNull()
    }

    private fun getRefreshedToken(refreshResponse: Response): String? {
        return if (refreshResponse.isSuccessful) {
            val responseBody = refreshResponse.body?.string() ?: return null
            parseAccessToken(responseBody)
        } else {
            null
        }
    }

    private fun parseAccessToken(json: String): String? {
        val regex = """"access_token"\s*:\s*"([^"]+)"""".toRegex()
        return regex.find(json)?.groupValues?.get(1)
    }

    private fun countPriorResponses(response: Response): Int {
        var count = 0
        var prior = response.priorResponse
        while (prior != null) {
            count++
            prior = prior.priorResponse
        }
        return count
    }

    private fun rebuildRequestWithToken(originalRequest: Request, token: String): Request {
        return originalRequest.newBuilder()
            .header("Authorization", "Bearer $token")
            .build().also {
                println("  [Auth] retry path: ${it.url.encodedPath} token: ${it.headers["Authorization"]}")
            }
    }

    companion object {
        const val MAX_RETRY_COUNT = 3
    }
}
