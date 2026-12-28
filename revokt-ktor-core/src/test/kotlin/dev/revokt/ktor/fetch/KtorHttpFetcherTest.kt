// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.ktor.fetch

import com.sun.net.httpserver.HttpExchange
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.RevoktInternalApi
import dev.revokt.ktor.KtorHttpFetcher
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import org.junit.jupiter.api.Timeout
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.GZIPOutputStream
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * `KtorHttpFetcher` over a real engine, Ktor's CIO, against a loopback HTTPS server with a test CA (spec §4 `http`, §3
 * `HttpFetcher` and `FetchResponse`, §5.4 in ktor.md; test-plan.md `KtorHttpFetcherTest`, the (g) fetcher rows).
 */
@Timeout(60)
class KtorHttpFetcherTest {
    private val trustManager = TestPki.recordingTrustManager()
    private val clients = Collections.synchronizedList(ArrayList<HttpClient>())

    /** A CIO client over the test CA. */
    private fun cio(trust: RecordingTrustManager = trustManager): HttpClient =
        HttpClient(CIO) { engine { https { this.trustManager = trust } } }.also { clients.add(it) }

    private fun fetcher(client: HttpClient = cio()): KtorHttpFetcher = KtorHttpFetcher(client)

    @AfterTest
    fun closeClients() {
        for (client in clients) client.close()
    }

    private fun FetchResponse.header(name: String): List<String> =
        headers.entries.filter { it.key.equals(name, ignoreCase = true) }.flatMap { it.value }

    @Test
    fun `a 200 returns status, headers and body over the engine's TLS, and the request carries its headers`() {
        val handlers = mapOf("/ok" to respond(200, "hello".encodeToByteArray(), "Backoff" to "30"))
        LoopbackHttps(handlers = handlers).use { server ->
            val req = request(server.url("/ok"), header = "Accept-Encoding" to "br")
            val response = fetcher().fetch(req)
            assertEquals(200, response.status)
            assertContentEquals("hello".encodeToByteArray(), response.body)
            assertEquals(listOf("30"), response.header("Backoff"))
            val seen = server.seen.single()
            assertEquals(listOf("revokt-test"), seen.headers["user-agent"])
            assertEquals(listOf("\"1700000000000\""), seen.headers["if-none-match"])
            assertEquals(listOf("gzip"), seen.headers["accept-encoding"], "the fetcher asks for gzip, not br")
            assertTrue(trustManager.serverChecks.isNotEmpty(), "the handshake ran through the engine's trust manager")
        }
    }

    @Test
    fun `data-path (g) a Remote Settings 3xx is returned with its status, never followed`() {
        val fetcher = fetcher()
        for (status in listOf(301, 302, 303, 307, 308)) {
            val handlers =
                mapOf(
                    "/from" to respond(status, ByteArray(0), "Location" to "/to"),
                    "/to" to respond(200, "followed".encodeToByteArray()),
                )
            LoopbackHttps(handlers = handlers).use { server ->
                val response = fetcher.fetch(request(server.url("/from")))
                assertEquals(status, response.status)
                assertEquals(listOf("/to"), response.header("Location"))
                assertEquals(0, server.hits("/to"), "a $status was followed")
            }
        }
    }

    @Test
    fun `data-path (g) a 401 or 407 on the Ktor fetcher is returned with its status and headers, and no body`() {
        val handlers =
            mapOf(
                "/401" to respond(401, "secret".encodeToByteArray(), "WWW-Authenticate" to "Basic realm=\"r\""),
                "/407" to respond(407, "secret".encodeToByteArray(), "Proxy-Authenticate" to "Basic realm=\"p\""),
            )
        LoopbackHttps(handlers = handlers).use { server ->
            val fetcher = fetcher()
            val unauthorized = fetcher.fetch(request(server.url("/401")))
            assertEquals(401, unauthorized.status)
            assertEquals(listOf("Basic realm=\"r\""), unauthorized.header("WWW-Authenticate"))
            assertEquals(0, unauthorized.body.size)
            val proxy = fetcher.fetch(request(server.url("/407")))
            assertEquals(407, proxy.status)
            assertEquals(listOf("Basic realm=\"p\""), proxy.header("Proxy-Authenticate"))
            assertEquals(0, proxy.body.size)
            assertEquals(1, server.hits("/401"))
            assertEquals(1, server.hits("/407"))
        }
    }

    @Test
    fun `a 304 is returned with no body, and a 5xx with its body under the cap`() {
        val handlers =
            mapOf(
                "/304" to respond(304, ByteArray(0), "ETag" to "\"5\""),
                "/503" to respond(503, "busy".encodeToByteArray(), "Retry-After" to "60"),
            )
        LoopbackHttps(handlers = handlers).use { server ->
            val fetcher = fetcher()
            val notModified = fetcher.fetch(request(server.url("/304")))
            assertEquals(304, notModified.status)
            assertEquals(0, notModified.body.size)
            assertEquals(listOf("\"5\""), notModified.header("ETag"))
            val busy = fetcher.fetch(request(server.url("/503")))
            assertEquals(503, busy.status)
            assertContentEquals("busy".encodeToByteArray(), busy.body)
            assertEquals(listOf("60"), busy.header("Retry-After"))
        }
    }

    @Test
    fun `a gzip body is inflated and its Content-Encoding and Content-Length are dropped`() {
        val plain = "inflated by the fetcher".encodeToByteArray()
        val handlers =
            mapOf(
                "/gz" to respond(200, gzip(plain), "Content-Encoding" to "gzip", "ETag" to "\"7\""),
                "/xgz" to respond(200, gzip(plain), "Content-Encoding" to "x-gzip"),
            )
        LoopbackHttps(handlers = handlers).use { server ->
            for (path in listOf("/gz", "/xgz")) {
                val response = fetcher().fetch(request(server.url(path)))
                assertContentEquals(plain, response.body)
                assertEquals(emptyList(), response.header("Content-Encoding"))
                assertEquals(emptyList(), response.header("Content-Length"))
            }
            assertEquals(listOf("\"7\""), fetcher().fetch(request(server.url("/gz"))).header("ETag"))
        }
    }

    @Test
    fun `data-path (g) a gzip body inflating past its cap throws before the cap is exceeded`() {
        // 64 MiB of zeros in about 64 KiB of gzip: an uncapped read would buffer all of it.
        val bomb = gzip(ByteArray(64 shl 20))
        val handlers =
            mapOf(
                "/bomb" to respond(200, bomb, "Content-Encoding" to "gzip"),
                "/exact" to respond(200, gzip(ByteArray(4096)), "Content-Encoding" to "gzip"),
                "/over" to respond(200, gzip(ByteArray(4097)), "Content-Encoding" to "gzip"),
            )
        val fetcher = fetcher()
        LoopbackHttps(handlers = handlers).use { server ->
            assertFailsWith<BodyOverCapException> { fetcher.fetch(request(server.url("/bomb"), maxBodyBytes = 4096)) }
            assertEquals(4096, fetcher.fetch(request(server.url("/exact"), maxBodyBytes = 4096)).body.size)
            assertFailsWith<BodyOverCapException> { fetcher.fetch(request(server.url("/over"), maxBodyBytes = 4096)) }
        }
    }

    @Test
    fun `an identity body over the cap throws, and so does an encoding other than gzip or identity`() {
        val handlers =
            mapOf(
                "/big" to respond(200, ByteArray(10_000)),
                "/br" to respond(200, "x".encodeToByteArray(), "Content-Encoding" to "br"),
            )
        LoopbackHttps(handlers = handlers).use { server ->
            val fetcher = fetcher()
            assertFailsWith<BodyOverCapException> { fetcher.fetch(request(server.url("/big"), maxBodyBytes = 9_999)) }
            assertEquals(10_000, fetcher.fetch(request(server.url("/big"), maxBodyBytes = 10_000)).body.size)
            val e = assertFailsWith<IOException> { fetcher.fetch(request(server.url("/br"))) }
            assertTrue("Content-Encoding" in e.message.orEmpty(), "${e.message}")
        }
    }

    @Test
    fun `the engine's trust decides the handshake, and a certificate for another host fails`() {
        LoopbackHttps(handlers = mapOf("/ok" to respond(200))).use { server ->
            // The platform's trust manager (cacerts), which does not hold the test CA: the engine's trust decides.
            val platform =
                TrustManagerFactory
                    .getInstance(TrustManagerFactory.getDefaultAlgorithm())
                    .apply { init(null as KeyStore?) }
                    .trustManagers
                    .single() as X509ExtendedTrustManager
            assertFailsWith<Exception> {
                fetcher(
                    cio(RecordingTrustManager(platform)),
                ).fetch(request(server.url("/ok")))
            }
            assertEquals(0, server.hits("/ok"))
        }
        LoopbackHttps(leaf = TestPki.wrongHost, handlers = mapOf("/ok" to respond(200))).use { server ->
            assertFailsWith<Exception> { fetcher().fetch(request(server.url("/ok"))) }
            assertEquals(0, server.hits("/ok"))
        }
    }

    @Test
    fun `timeoutMillis bounds a body that never ends`() {
        val handlers = mapOf("/trickle" to trickle())
        LoopbackHttps(handlers = handlers).use { server ->
            val started = System.nanoTime()
            assertFailsWith<SocketTimeoutException> {
                fetcher().fetch(request(server.url("/trickle"), timeoutMillis = 500))
            }
            val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
            assertTrue(elapsed < 10_000, "the fetch took $elapsed ms past a 500 ms timeout")
            assertTrue(!Thread.currentThread().isInterrupted)
        }
    }

    @Test
    fun `timeoutMillis ends a handshake that trickles in`() =
        endsAtTheDeadline(DripServer(DripServer.TLS_RECORD_HEADER, awaitRequest = false))

    @Test
    fun `timeoutMillis ends response headers or a gzip header that never end`() {
        val tls = TestPki.serverContext(TestPki.loopback).serverSocketFactory
        endsAtTheDeadline(DripServer("HTTP/1.1 200 OK\r\nX: ".encodeToByteArray(), factory = tls))
        // CIO reads a body of no declared length only when the server says it will close.
        val head = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Encoding: gzip\r\n\r\n"
        val gzip = head.encodeToByteArray() + DripServer.GZIP_FILE_NAME
        endsAtTheDeadline(DripServer(gzip, factory = tls))
        endsAtTheDeadline(DripServer(gzip, ByteArray(8192) { 'a'.code.toByte() }, gapMillis = 0, factory = tls))
    }

    /** Runs one fetch with a 500 ms timeout on a thread of its own, which must end within 5 s of a server that drips. */
    private fun endsAtTheDeadline(server: DripServer) {
        server.use {
            val fetcher = fetcher()
            val thrown = AtomicReference<Throwable?>()
            val worker =
                Thread {
                    thrown.set(
                        runCatching { fetcher.fetch(request(it.url, timeoutMillis = 500)) }.exceptionOrNull(),
                    )
                }
            worker.isDaemon = true
            worker.start()
            worker.join(5_000)
            assertTrue(!worker.isAlive, "still fetching: " + worker.stackTrace.take(8).joinToString(" < "))
            assertTrue(thrown.get() is IOException, "threw ${thrown.get()}")
        }
    }

    @Test
    fun `an interrupt while the body is read ends the fetch with InterruptedIOException, the flag left set`() {
        interruptMidBody(gzip = false)
    }

    @Test
    fun `an interrupt while a gzip body is inflated ends the fetch the same way`() {
        interruptMidBody(gzip = true)
    }

    private fun interruptMidBody(gzip: Boolean) {
        val firstChunk = CountDownLatch(1)
        val handlers = mapOf("/trickle" to trickle(gzip) { firstChunk.countDown() })
        LoopbackHttps(handlers = handlers).use { server ->
            val fetcher = fetcher()
            val thrown = AtomicReference<Throwable>()
            val flag = AtomicReference<Boolean>()
            val worker =
                Thread {
                    try {
                        fetcher.fetch(request(server.url("/trickle"), timeoutMillis = 30_000))
                    } catch (e: Throwable) {
                        thrown.set(e)
                    }
                    flag.set(Thread.currentThread().isInterrupted)
                }
            worker.start()
            assertTrue(firstChunk.await(20, TimeUnit.SECONDS))
            Thread.sleep(200)
            worker.interrupt()
            worker.join(20_000)
            assertTrue(!worker.isAlive, "the fetch did not end on the interrupt")
            assertTrue(thrown.get() is InterruptedIOException, "threw ${thrown.get()}")
            assertEquals(true, flag.get())
        }
    }
}

internal fun request(
    url: String,
    maxBodyBytes: Long = 1 shl 20,
    timeoutMillis: Long = 10_000,
    header: Pair<String, String>? = null,
): FetchRequest =
    FetchRequest
        .Builder()
        .url(url)
        .header("User-Agent", "revokt-test")
        .header("If-None-Match", "\"1700000000000\"")
        .apply { header?.let { header(it.first, it.second) } }
        .maxBodyBytes(maxBodyBytes)
        .timeoutMillis(timeoutMillis)
        .build()

internal fun gzip(bytes: ByteArray): ByteArray =
    ByteArrayOutputStream().also { out -> GZIPOutputStream(out).use { it.write(bytes) } }.toByteArray()

/**
 * Sends a chunked 200 and one chunk (when [gzip], a `Content-Encoding: gzip` header and a sync-flushed deflate block,
 * so the decoder has bytes to inflate), calls [afterFirst], then holds the body open until the server stops.
 */
private fun trickle(
    gzip: Boolean = false,
    afterFirst: () -> Unit = {},
): (HttpExchange) -> Unit =
    { exchange ->
        if (gzip) exchange.responseHeaders.add("Content-Encoding", "gzip")
        exchange.sendResponseHeaders(200, 0)
        if (gzip) {
            val deflater = GZIPOutputStream(exchange.responseBody, true)
            deflater.write(ByteArray(1024))
            deflater.flush()
        } else {
            exchange.responseBody.write(ByteArray(16))
            exchange.responseBody.flush()
        }
        afterFirst()
        try {
            Thread.sleep(60_000)
        } catch (_: InterruptedException) {
            // The server is stopping.
        }
    }
