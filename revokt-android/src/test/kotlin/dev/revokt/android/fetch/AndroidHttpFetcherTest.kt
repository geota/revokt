// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android.fetch

import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.android.AndroidHttpFetcher
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.Timeout
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.Authenticator
import java.net.InetAddress
import java.net.PasswordAuthentication
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.GZIPOutputStream
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import org.junit.Rule as JUnitRule

/**
 * `AndroidHttpFetcher` against a loopback HTTPS server with a test CA (spec §3 `HttpFetcher`, §4 `http`, `android.md`
 * "The fetcher"), on the JVM's `HttpsURLConnection`: the guards it shares with `JdkHttpFetcher`, and that it sets no
 * per-connection authenticator. The platform's own behaviour (the 401 and 407 rows, the SAN row on Android's
 * `HttpsURLConnection`) is `AndroidFetcherDeviceTest`'s, on the emulator.
 */
@OptIn(RevoktInternalApi::class)
class AndroidHttpFetcherTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    private val fetcher =
        AndroidHttpFetcher.over {
            TestPki
                .clientContext(
                    TestPki.recordingTrustManager(),
                ).socketFactory
        }

    @After
    fun reset() {
        Authenticator.setDefault(null)
        Thread.interrupted()
    }

    private fun request(
        url: String,
        maxBodyBytes: Long = 1 shl 20,
        timeoutMillis: Long = 10_000,
    ): FetchRequest =
        FetchRequest
            .Builder()
            .url(url)
            .header("User-Agent", "revokt-test")
            .header("Accept-Encoding", "br")
            .maxBodyBytes(maxBodyBytes)
            .timeoutMillis(timeoutMillis)
            .build()

    private fun FetchResponse.header(name: String): List<String> =
        headers.entries.filter { it.key.equals(name, ignoreCase = true) }.flatMap { it.value }

    private fun gzip(bytes: ByteArray): ByteArray =
        ByteArrayOutputStream().also { out -> GZIPOutputStream(out).use { it.write(bytes) } }.toByteArray()

    @Test
    fun `android fetcher a 200 is returned, a gzip body inflated, with gzip and Connection close asked`() {
        val body = "hello".repeat(100).encodeToByteArray()
        val handlers = mapOf("/ok" to respond(200, gzip(body), "Content-Encoding" to "gzip", "Backoff" to "30"))
        LoopbackHttps(handlers = handlers).use { server ->
            val response = fetcher.fetch(request(server.url("/ok")))
            assertEquals(200, response.status)
            assertArrayEquals(body, response.body)
            assertEquals(listOf("30"), response.header("Backoff"))
            assertEquals(emptyList<String>(), response.header("Content-Encoding"))
            val seen = server.seen.single().headers
            assertEquals(listOf("gzip"), seen["accept-encoding"])
            assertEquals(listOf("close"), seen["connection"])
            assertEquals(listOf("revokt-test"), seen["user-agent"])
        }
    }

    @Test
    fun `android fetcher fetches https only and names no URL beyond its scheme`() {
        val e = assertThrows(IOException::class.java) { fetcher.fetch(request("http://127.0.0.1:1/x")) }
        assertEquals("AndroidHttpFetcher fetches https only, got http", e.message)
    }

    @Test
    fun `android fetcher a socket factory from revokt's sslContext fails every fetch before any request`() {
        // Spec §10 "No self-lockout": the check JdkHttpFetcher shares, at fetch time (JdkHttpFetcherLockoutTest).
        val revokt =
            Revokt
                .builder()
                .seed(SeedSource.none())
                .storage(RevoktStorage.inMemory())
                .http(HttpFetcher { throw IOException("unused") })
                .build()
        try {
            val wired = AndroidHttpFetcher.over { revokt.sslContext().socketFactory }
            LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
                val e = assertThrows(IOException::class.java) { wired.fetch(request(server.url("/ok"))) }
                assertEquals("AndroidHttpFetcher's socket factory is wired with revokt", e.message)
                assertEquals(0, server.hits("/ok"))
            }
        } finally {
            revokt.close()
        }
    }

    @Test
    fun `android fetcher timeoutMillis ends a handshake that trickles in`() =
        endsAtTheDeadline(DripServer(DripServer.TLS_RECORD_HEADER, awaitRequest = false))

    @Test
    fun `android fetcher timeoutMillis ends response headers or a gzip header that never end`() {
        val tls = TestPki.serverContext(TestPki.loopback).serverSocketFactory
        endsAtTheDeadline(DripServer("HTTP/1.1 200 OK\r\nX: ".encodeToByteArray(), factory = tls))
        val gzip = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".encodeToByteArray() + DripServer.GZIP_FILE_NAME
        endsAtTheDeadline(DripServer(gzip, factory = tls))
        endsAtTheDeadline(DripServer(gzip, ByteArray(8192) { 'a'.code.toByte() }, gapMillis = 0, factory = tls))
    }

    /** Runs one fetch with a 500 ms timeout on a thread of its own, which must end within 5 s of a server that drips. */
    private fun endsAtTheDeadline(server: DripServer) {
        server.use {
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
            assertTrue("still fetching: " + worker.stackTrace.take(8).joinToString(" < "), !worker.isAlive)
            assertTrue("threw ${thrown.get()}", thrown.get() is SocketTimeoutException)
        }
    }

    @Test
    fun `android fetcher a redirect is returned unfollowed`() {
        val handlers = mapOf("/moved" to respond(302, ByteArray(0), "Location" to "/ok"), "/ok" to respond(200))
        LoopbackHttps(handlers = handlers).use { server ->
            assertEquals(302, fetcher.fetch(request(server.url("/moved"))).status)
            assertEquals(0, server.hits("/ok"))
        }
    }

    @Test
    fun `android fetcher a body over maxBodyBytes, inflated or not, throws`() {
        val big = ByteArray(4096) { 'a'.code.toByte() }
        val handlers =
            mapOf("/raw" to respond(200, big), "/gz" to respond(200, gzip(big), "Content-Encoding" to "gzip"))
        LoopbackHttps(handlers = handlers).use { server ->
            assertThrows(IOException::class.java) { fetcher.fetch(request(server.url("/raw"), maxBodyBytes = 4095)) }
            assertThrows(IOException::class.java) { fetcher.fetch(request(server.url("/gz"), maxBodyBytes = 4095)) }
            assertEquals(4096, fetcher.fetch(request(server.url("/gz"), maxBodyBytes = 4096)).body.size)
        }
    }

    @Test
    fun `android fetcher a certificate lacking the host's SAN fails, whatever the default hostname verifier says`() {
        val previous = HttpsURLConnection.getDefaultHostnameVerifier()
        HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true }
        try {
            LoopbackHttps(leaf = TestPki.wrongHost, handlers = mapOf("/ok" to respond(200))).use { server ->
                assertThrows(IOException::class.java) { fetcher.fetch(request(server.url("/ok"))) }
                assertEquals(0, server.hits("/ok"))
            }
        } finally {
            HttpsURLConnection.setDefaultHostnameVerifier(previous)
        }
    }

    @Test
    fun `android fetcher a default factory that presets endpoint identification is refused, as on the JDK`() {
        val presetting =
            AndroidHttpFetcher.over {
                Presetting(TestPki.clientContext(TestPki.recordingTrustManager()).socketFactory)
            }
        LoopbackHttps(handlers = mapOf("/ok" to respond(200))).use { server ->
            assertThrows(IOException::class.java) { presetting.fetch(request(server.url("/ok"))) }
            assertEquals(0, server.hits("/ok"))
        }
    }

    @Test
    fun `android fetcher a 401 with no default authenticator is returned with its status, unanswered`() {
        val handlers = mapOf("/auth" to respond(401, ByteArray(0), "WWW-Authenticate" to "Basic realm=\"r\""))
        LoopbackHttps(handlers = handlers).use { server ->
            assertEquals(401, fetcher.fetch(request(server.url("/auth"))).status)
            assertEquals(1, server.hits("/auth"))
        }
    }

    @Test
    fun `android fetcher residual 12 no per-connection authenticator, so the VM-global one answers a 401 Basic`() {
        // Documents android.md's residual: the platform answers a Basic challenge from Authenticator.getDefault(), and
        // no per-connection switch exists on Android (this JVM's HttpsURLConnection does the same).
        Authenticator.setDefault(Answering)
        val handlers = mapOf("/auth" to challengeUnless("authorization", 401, "WWW-Authenticate"))
        LoopbackHttps(handlers = handlers).use { server ->
            val status = fetcher.fetch(request(server.url("/auth"))).status
            assertEquals(2, server.hits("/auth"))
            val last = server.seen.last()
            assertTrue(last.headers.containsKey("authorization"))
            assertEquals(200, status)
        }
    }

    @Test
    fun `android fetcher a 407 never succeeds, with or without a default authenticator`() {
        // On Android the platform throws (android.md); here the 407 comes back. Either way FAILED, never a 2xx.
        for (authenticator in listOf(null, Answering)) {
            Authenticator.setDefault(authenticator)
            val handler = challengeUnless("proxy-authorization", 407, "Proxy-Authenticate")
            LoopbackHttps(handlers = mapOf("/proxy" to handler)).use { server ->
                val status = runCatching { fetcher.fetch(request(server.url("/proxy"))).status }.getOrNull()
                assertNotEquals("$authenticator", 200, status)
                assertTrue("$authenticator", server.seen.none { it.headers.containsKey("proxy-authorization") })
            }
        }
    }

    @Test
    fun `android fetcher an interrupt before connecting throws InterruptedIOException, the flag kept`() {
        LoopbackHttps(handlers = mapOf("/ok" to respond(200))).use { server ->
            Thread.currentThread().interrupt()
            assertThrows(InterruptedIOException::class.java) { fetcher.fetch(request(server.url("/ok"))) }
            assertTrue(Thread.currentThread().isInterrupted)
            assertEquals(0, server.hits("/ok"))
        }
    }

    /** Answers 200 when the request carries [header], else [status] with a Basic challenge in [challenge]. */
    private fun challengeUnless(
        header: String,
        status: Int,
        challenge: String,
    ): (com.sun.net.httpserver.HttpExchange) -> Unit =
        { exchange ->
            if (exchange.requestHeaders.containsKey(header)) {
                respond(200)(exchange)
            } else {
                respond(status, ByteArray(0), challenge to "Basic realm=\"r\"")(exchange)
            }
        }

    /** A default authenticator that answers every challenge, server or proxy. */
    private object Answering : Authenticator() {
        override fun getPasswordAuthentication(): PasswordAuthentication =
            PasswordAuthentication("u", "p".toCharArray())

        override fun toString(): String = "Answering"
    }

    /** [delegate]'s sockets with endpoint identification `HTTPS` already set. */
    private class Presetting(
        private val delegate: SSLSocketFactory,
    ) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

        private fun preset(socket: Socket): Socket =
            socket.also {
                val ssl = it as SSLSocket
                ssl.sslParameters = ssl.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            }

        override fun createSocket(): Socket = preset(delegate.createSocket())

        override fun createSocket(
            s: Socket,
            host: String,
            port: Int,
            autoClose: Boolean,
        ): Socket = preset(delegate.createSocket(s, host, port, autoClose))

        override fun createSocket(
            host: String,
            port: Int,
        ): Socket = preset(delegate.createSocket(host, port))

        override fun createSocket(
            host: String,
            port: Int,
            localHost: InetAddress,
            localPort: Int,
        ): Socket = preset(delegate.createSocket(host, port, localHost, localPort))

        override fun createSocket(
            host: InetAddress,
            port: Int,
        ): Socket = preset(delegate.createSocket(host, port))

        override fun createSocket(
            address: InetAddress,
            port: Int,
            localAddress: InetAddress,
            localPort: Int,
        ): Socket = preset(delegate.createSocket(address, port, localAddress, localPort))
    }
}
