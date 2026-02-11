package com.example.authenticatordemo

import okhttp3.Interceptor
import okhttp3.Response

/**
 * Interceptor that attaches an Authorization header to every outgoing request.
 *
 * Does NOT add the header for /auth/refresh because that endpoint uses
 * a refresh_token body instead of a Bearer token.
 */
class AccessTokenInterceptor(
    private val tokenStorage: TokenStorage
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val originalRequest = chain.request()
        val path = originalRequest.url.encodedPath

        // Skip Authorization header for the refresh endpoint
        if (path.contains("/auth/refresh")) {
            return chain.proceed(originalRequest)
        }

        val token = tokenStorage.accessToken

        val authenticatedRequest = originalRequest.newBuilder()
            .header("Authorization", "Bearer $token")
            .build()

        return chain.proceed(authenticatedRequest)
    }
}
