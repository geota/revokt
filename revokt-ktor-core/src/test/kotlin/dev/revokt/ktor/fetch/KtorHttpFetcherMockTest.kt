// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.ktor.fetch

import dev.revokt.ktor.KtorHttpFetcher
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.HttpRequestRetry
import io.ktor.client.plugins.cache.HttpCache
import io.ktor.client.plugins.cookies.ConstantCookiesStorage
import io.ktor.client.plugins.cookies.HttpCookies
import io.ktor.client.plugins.defaultRequest
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.Cookie
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.io.InterruptedIOException
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `KtorHttpFetcher` over Ktor's `MockEngine` (spec §4 `http`, §5.4 in ktor.md; test-plan.md `KtorHttpFetcherTest`): the
 * fetcher sends through a client of its own over the consumer's engine, so none of the consumer client's plugins sees a
 * revokt request, and the consumer's client is left as it was.
 */
@Timeout(60)
class KtorHttpFetcherMockTest {
    private val clients = ArrayList<HttpClient>()

    private fun mock(handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData): MockEngine =
        MockEngine(handler)

    private fun track(client: HttpClient): HttpClient = client.also { clients.add(it) }

    @AfterTest
    fun closeClients() {
        for (client in clients) client.close()
    }

    @Test
    fun `the consumer's cookies, default request headers and retries never reach a revokt request`() {
        val engine = mock { respond("busy", HttpStatusCode.ServiceUnavailable) }
        val consumer =
            track(
                HttpClient(engine) {
                    install(HttpCookies) {
                        storage =
                            ConstantCookiesStorage(Cookie("session", "secret", domain = "feed.example", path = "/"))
                    }
                    install(HttpRequestRetry) {
                        retryOnServerErrors(maxRetries = 3)
                        constantDelay(millis = 1)
                    }
                    defaultRequest { headers.append(HttpHeaders.Authorization, "Bearer consumer-token") }
                },
            )
        val response = KtorHttpFetcher(consumer).fetch(request("https://feed.example/v1/x"))
        assertEquals(503, response.status)
        val sent = engine.requestHistory.single()
        assertNull(sent.headers[HttpHeaders.Cookie], "the consumer's cookie was sent")
        assertNull(sent.headers[HttpHeaders.Authorization], "the consumer's default header was sent")
        assertEquals("revokt-test", sent.headers[HttpHeaders.UserAgent])
        assertEquals("\"1700000000000\"", sent.headers[HttpHeaders.IfNoneMatch])
        assertEquals("gzip", sent.headers[HttpHeaders.AcceptEncoding])
        // The consumer's own request still runs every plugin.
        runBlocking { consumer.get("https://feed.example/own") }
        val own = engine.requestHistory.drop(1)
        assertEquals(4, own.size, "the consumer's retries")
        assertTrue(
            own.all { "session=secret" in it.headers[HttpHeaders.Cookie].orEmpty() },
            "${own.map { it.headers }}",
        )
        assertTrue(own.all { it.headers[HttpHeaders.Authorization] == "Bearer consumer-token" })
    }

    @Test
    fun `the consumer's HttpCache never serves a revokt request`() {
        var served = 0
        val engine =
            mock {
                served++
                respond("v$served", HttpStatusCode.OK, headersOf(HttpHeaders.CacheControl, "max-age=600"))
            }
        val consumer = track(HttpClient(engine) { install(HttpCache) })
        runBlocking {
            assertEquals("v1", consumer.get("https://feed.example/c").bodyAsText())
            assertEquals("v1", consumer.get("https://feed.example/c").bodyAsText(), "the consumer's cache serves it")
        }
        val fetched = KtorHttpFetcher(consumer).fetch(request("https://feed.example/c"))
        assertContentEquals("v2".encodeToByteArray(), fetched.body)
        assertEquals(2, engine.requestHistory.size)
    }

    @Test
    fun `a redirect the consumer's client would follow is returned unfollowed`() {
        val engine =
            mock { req ->
                if (req.url.encodedPath == "/from") {
                    respond("", HttpStatusCode.Found, headersOf(HttpHeaders.Location, "https://feed.example/to"))
                } else {
                    respond("followed", HttpStatusCode.OK)
                }
            }
        val consumer = track(HttpClient(engine))
        val response = KtorHttpFetcher(consumer).fetch(request("https://feed.example/from"))
        assertEquals(302, response.status)
        assertEquals(1, engine.requestHistory.size)
        // The consumer's client keeps its default: it follows.
        runBlocking { assertEquals("followed", consumer.get("https://feed.example/from").bodyAsText()) }
    }

    @Test
    fun `only https is fetched, and nothing reaches the engine otherwise`() {
        val engine = mock { respond("x") }
        val fetcher = KtorHttpFetcher(track(HttpClient(engine)))
        for (url in listOf("http://feed.example/x", "ws://feed.example/x", "not a url")) {
            assertFailsWith<IOException> { fetcher.fetch(request(url)) }
        }
        assertEquals(0, engine.requestHistory.size)
    }

    @Test
    fun `timeoutMillis bounds a request that never answers`() {
        val engine =
            mock {
                delay(30_000)
                respond("late")
            }
        val started = System.nanoTime()
        assertFailsWith<SocketTimeoutException> {
            KtorHttpFetcher(track(HttpClient(engine))).fetch(request("https://feed.example/x", timeoutMillis = 300))
        }
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 10_000)
    }

    @Test
    fun `an interrupt before the request sends nothing and keeps the flag`() {
        val engine = mock { respond("x") }
        val fetcher = KtorHttpFetcher(track(HttpClient(engine)))
        Thread.currentThread().interrupt()
        try {
            assertFailsWith<InterruptedIOException> { fetcher.fetch(request("https://feed.example/x")) }
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
        assertEquals(0, engine.requestHistory.size)
    }

    @Test
    fun `an interrupt while the request runs ends it with InterruptedIOException, the flag left set`() {
        val inHandler = CountDownLatch(1)
        val engine =
            mock {
                inHandler.countDown()
                delay(30_000)
                respond("late")
            }
        val fetcher = KtorHttpFetcher(track(HttpClient(engine)))
        val thrown = AtomicReference<Throwable>()
        val flag = AtomicReference<Boolean>()
        val worker =
            Thread {
                try {
                    fetcher.fetch(request("https://feed.example/x", timeoutMillis = 30_000))
                } catch (e: Throwable) {
                    thrown.set(e)
                }
                flag.set(Thread.currentThread().isInterrupted)
            }
        worker.start()
        assertTrue(inHandler.await(20, TimeUnit.SECONDS))
        worker.interrupt()
        worker.join(20_000)
        assertTrue(!worker.isAlive, "the fetch did not end on the interrupt")
        assertTrue(thrown.get() is InterruptedIOException, "threw ${thrown.get()}")
        assertEquals(true, flag.get())
    }
}
