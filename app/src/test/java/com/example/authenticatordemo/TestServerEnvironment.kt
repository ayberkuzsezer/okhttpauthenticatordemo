package com.example.authenticatordemo

import okhttp3.Authenticator
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
/**
 * Generic test environment for custom authenticator variants.
 * Used by standalone broken authenticator tests.
 */
class TestEnviroment(
    val client: OkHttpClient,
    val baseUrl: String,
    val serverRefreshCount: AtomicInteger,
    val serverDataCount: AtomicInteger
) {
    fun call(path: String = "/api/data"): Response =
        client.newCall(Request.Builder().url("$baseUrl$path").get().build()).execute()

    fun getParallel(
        count: Int = 5,
        path: String = "/api/data",
        timeoutSeconds: Long = 10
    ): List<Int> {
        val executor = Executors.newFixedThreadPool(count)
        val latch = CountDownLatch(count)
        val responses = Array(count) { -1 }

        for (i in 0 until count) {
            executor.submit {
                runCatching {
                    call("$path?req=$i").code
                }.onSuccess { code ->
                    responses[i] = code
                }.onFailure {
                    responses[i] = -1
                }.also {
                    latch.countDown()
                }
            }
        }

        latch.await(timeoutSeconds, TimeUnit.SECONDS)
        executor.shutdown()
        return responses.toList()
    }

    companion object {
        /**
         * Creates an environment where the SAME client is used for refresh calls.
         * This causes the authenticator to be invoked on refresh 401s too (for Guard #1 test).
         *
         * @param authFactory receives (TokenStorage, clientProvider, baseUrlProvider)
         */
        fun <T : Authenticator> startServer(
            server: MockWebServer,
            tokenStorage: TokenStorage,
            onData: (auth: String) -> MockResponse,
            onRefresh: (callCount: Int) -> MockResponse,
            initialToken: String = "expired",
            authFactory: (TokenStorage, () -> OkHttpClient, () -> String) -> T
        ): Pair<TestEnviroment, T> {
            val serverRefreshCount = AtomicInteger(0)
            val serverDataCount = AtomicInteger(0)

            setupDispatcher(server, onData, onRefresh, serverRefreshCount, serverDataCount)
            server.start()
            val baseUrl = server.url("/").toString().trimEnd('/')
            tokenStorage.reset(initialAccessToken = initialToken)

            lateinit var mainClient: OkHttpClient
            val authenticator = authFactory(tokenStorage, { mainClient }, { baseUrl })

            mainClient = OkHttpClient.Builder()
                .addInterceptor(AccessTokenInterceptor(tokenStorage))
                .authenticator(authenticator)
                .build()

            val env = TestEnviroment(mainClient, baseUrl, serverRefreshCount, serverDataCount)
            return env to authenticator
        }

        private fun setupDispatcher(
            server: MockWebServer,
            onData: (auth: String) -> MockResponse,
            onRefresh: (callCount: Int) -> MockResponse,
            refreshCount: AtomicInteger,
            dataCount: AtomicInteger
        ) {
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val path = request.path ?: return MockResponseFactory.notFound()
                    return when {
                        path.startsWith("/api/data") -> {
                            dataCount.incrementAndGet()
                            onData(request.getHeader("Authorization") ?: "")
                        }

                        path.startsWith("/auth/refresh") -> {
                            onRefresh(refreshCount.incrementAndGet())
                        }

                        else -> MockResponseFactory.notFound()
                    }
                }
            }
        }
    }
}

