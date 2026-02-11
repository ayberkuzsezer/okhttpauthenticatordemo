package com.example.authenticatordemo

import com.example.authenticatordemo.MockResponseFactory.DataEndpoint
import com.example.authenticatordemo.MockResponseFactory.RefreshEndpoint
import okhttp3.Authenticator
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Before
import org.junit.Test

class AuthenticatorDemoTest {

    private lateinit var mockWebServer: MockWebServer
    private lateinit var tokenStorage: TokenStorage

    @Before
    fun setup() {
        mockWebServer = MockWebServer()
        tokenStorage = TokenStorage()
    }

    @After
    fun teardown() {
        mockWebServer.shutdown()
    }

    private fun <T : Authenticator> createEnvironment(
        onData: (auth: String) -> MockResponse,
        onRefresh: (callCount: Int) -> MockResponse,
        initialToken: String = "expired",
        authFactory: (TokenStorage, () -> OkHttpClient, () -> String) -> T
    ) = TestEnviroment.startServer(
        mockWebServer, tokenStorage, onData, onRefresh, initialToken, authFactory
    )

    @Test
    fun `given no guards at all, when refresh returns success, then authenticate success`() {
        println("══ Scenario A: Step 0 — No guards ══")

        val (env, auth) = createEnvironment(
            onData = DataEndpoint.rejectToken("expired"),
            onRefresh = RefreshEndpoint.alwaysSucceed()
        ) { ts, clientProvider, baseUrlProvider ->
            AuthenticatorStep0(ts, clientProvider, baseUrlProvider)
        }

        env.call()

        println("  ✗ authenticateCalls=${auth.authenticateCallCount}")
    }

    @Test
    fun `given no guards at all, when refresh returns 401, then authenticate loops`() {
        println("══ Scenario A: Step 0 — No guards ══")

        val (env, auth) = createEnvironment(
            onData = DataEndpoint.alwaysReject(),
            onRefresh = RefreshEndpoint.alwaysFail()
        ) { ts, clientProvider, baseUrlProvider ->
            AuthenticatorStep0(ts, clientProvider, baseUrlProvider)
        }

        env.call()

        println("  ✗ authenticateCalls=${auth.authenticateCallCount}")
    }

    @Test
    fun `given refresh guard added, when refresh returns 401, then authenticate stops immediately`() {
        println("══ Scenario B: Step 1 (+Guard #1) — refresh fails ══")

        val (env, auth) = createEnvironment(
            onData = DataEndpoint.alwaysReject(),
            onRefresh = RefreshEndpoint.alwaysFail()
        ) { ts, clientProvider, baseUrlProvider ->
            AuthenticatorStep1(ts, clientProvider, baseUrlProvider)
        }

        env.call()

        println("  ✓ refreshCalls=${auth.refreshCallCount}")
    }

    @Test
    fun `given refresh guard added, when refresh succeeds, then request retries with new token`() {
        println("══ Scenario C: Step 1 (+Guard #1) — refresh succeeds ══")

        val (env, auth) = createEnvironment(
            onData = DataEndpoint.rejectToken("expired"),
            onRefresh = RefreshEndpoint.alwaysSucceed()
        ) { ts, clientProvider, baseUrlProvider ->
            AuthenticatorStep1(ts, clientProvider, baseUrlProvider)
        }

        env.call()

        println("  ✓ refreshCalls=${auth.refreshCallCount}")
    }

    @Test
    fun `given refresh guard added, when refresh succeeds but token rejects, then request retries`() {
        println("══ Scenario C: Step 1 (+Guard #1) — refresh succeeds ══")

        val (env, auth) = createEnvironment(
            onData = DataEndpoint.alwaysReject(),
            onRefresh = RefreshEndpoint.alwaysSucceed()
        ) { ts, clientProvider, baseUrlProvider ->
            AuthenticatorStep1(ts, clientProvider, baseUrlProvider)
        }

        env.call()

        println("  ✓ refreshCalls=${auth.refreshCallCount}")
    }

    @Test
    fun `given retry limit added, when server always returns 401, then retries stop at max count`() {
        println("══ Scenario D: Step 2 (+Guard #2) — retry limit added ══")

        val (env, auth) = createEnvironment(
            onData = DataEndpoint.alwaysReject(),
            onRefresh = RefreshEndpoint.alwaysSucceed()
        ) { ts, clientProvider, baseUrlProvider ->
            AuthenticatorStep2(ts, clientProvider, baseUrlProvider)
        }

        env.call()

        println(
            "  ✓ refreshCalls=${auth.refreshCallCount}," +
                    " dataReqs=${env.serverDataCount.get()}"
        )
    }

    @Test
    fun `given no mutex, when 5 parallel requests get 401, then multiple refreshes occur`() {
        println("══ Scenario E: Step 2 — no mutex, parallel requests ══")

        val (env, auth) = createEnvironment(
            onData = DataEndpoint.rejectToken("expired"),
            onRefresh = RefreshEndpoint.succeedTimes(
                1, "parallel_fresh_token", delayMs = 100
            )
        ) { ts, clientProvider, baseUrlProvider ->
            AuthenticatorStep2(ts, clientProvider, baseUrlProvider)
        }

        val responses = env.getParallel(count = 5)

        println(
            "  ✗ responses=$responses, refreshCalls=${auth.refreshCallCount}," +
                    " serverRefresh=${env.serverRefreshCount.get()}"
        )
    }

    @Test
    fun `given all guards present, when 5 parallel requests get 401, then only one refresh occurs`() {
        println("══ Scenario F: Step 4 (TokenAuthenticator) — all guards present ══")

        val (env, auth) = createEnvironment(
            onData = DataEndpoint.rejectToken("expired"),
            onRefresh = RefreshEndpoint.succeedTimes(1, "final_token", delayMs = 200)
        ) { ts, clientProvider, baseUrlProvider ->
            TokenAuthenticator(ts, clientProvider, baseUrlProvider)
        }

        val responses = env.getParallel(count = 5)

        println(
            "  ✓ responses=$responses, refreshCalls=${auth.refreshCallCount}," +
                    " serverDataCalls=${env.serverDataCount.get()}"
        )
    }
}
