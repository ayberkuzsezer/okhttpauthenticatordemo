package com.example.authenticatordemo

import okhttp3.mockwebserver.MockResponse

/**
 * Factory for MockWebServer responses.
 *
 * Usage:
 *   startServer(
 *       onData    = DataEndpoint.rejectToken("expired"),
 *       onRefresh = RefreshEndpoint.succeedTimes(1)
 *   )
 */
object MockResponseFactory {

    fun ok(body: String = """{"data":"ok"}""") =
        MockResponse().setResponseCode(200).setBody(body)

    fun unauthorized(error: String = "unauthorized") =
        MockResponse().setResponseCode(401).setBody("""{"error":"$error"}""")

    fun tokenResponse(token: String) =
        MockResponse().setResponseCode(200).setBody("""{"access_token":"$token"}""")

    fun notFound() =
        MockResponse().setResponseCode(404)

    /** Response strategies for /api/data endpoint */
    object DataEndpoint {

        /** Rejects the specified tokens, accepts everything else */
        fun rejectToken(vararg expired: String): (String) -> MockResponse = { auth ->
            val token = auth.removePrefix("Bearer ").trim()
            if (token in expired || auth.isBlank()) unauthorized() else ok()
        }

        /** Always returns 401 */
        fun alwaysReject(): (String) -> MockResponse = { unauthorized() }
    }

    /** Response strategies for /auth/refresh endpoint */
    object RefreshEndpoint {

        /** First [count] calls succeed, the rest return 401 */
        fun succeedTimes(count: Int, tokenPrefix: String = "fresh_token", delayMs: Long = 0): (Int) -> MockResponse = { call ->
            if (delayMs > 0) Thread.sleep(delayMs)
            if (call <= count) tokenResponse("${tokenPrefix}_$call") else unauthorized()
        }

        /** Always succeeds, each call returns a different token */
        fun alwaysSucceed(tokenPrefix: String = "token_attempt"): (Int) -> MockResponse = { call ->
            tokenResponse("${tokenPrefix}_$call")
        }

        /** Always returns 401 */
        fun alwaysFail(): (Int) -> MockResponse = { unauthorized() }
    }
}
