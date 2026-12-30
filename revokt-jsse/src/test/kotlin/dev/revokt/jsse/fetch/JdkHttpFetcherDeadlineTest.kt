// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.fetch

import dev.revokt.FetchRequest
import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.JdkHttpFetcher
import org.conscrypt.Conscrypt
import org.junit.jupiter.api.Timeout
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.Provider
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ServerSocketFactory
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * `FetchRequest.timeoutMillis` ends the whole of a `JdkHttpFetcher` fetch (spec §3 `HttpFetcher`, §4 `http`), against
 * peers that keep sending and so never let a read time out. Every case runs over SunJSSE and Conscrypt, the two TLS
 * stacks the shared fetch meets.
 */
@OptIn(RevoktInternalApi::class)
@Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class JdkHttpFetcherDeadlineTest {
    private val tls = TestPki.serverContext(TestPki.loopback).serverSocketFactory

    @Test
    fun `timeoutMillis ends a handshake that trickles in`() =
        endsAtTheDeadline { DripServer(DripServer.TLS_RECORD_HEADER, awaitRequest = false) }

    @Test
    fun `timeoutMillis ends response headers that trickle in`() =
        endsAtTheDeadline { DripServer("HTTP/1.1 200 OK\r\nX: ".encodeToByteArray(), factory = tls) }

    @Test
    fun `timeoutMillis ends a gzip header that never ends, trickled or flooded`() {
        val prefix = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".encodeToByteArray() + DripServer.GZIP_FILE_NAME
        endsAtTheDeadline { DripServer(prefix, factory = tls) }
        endsAtTheDeadline { DripServer(prefix, ByteArray(8192) { 'a'.code.toByte() }, gapMillis = 0, factory = tls) }
    }

    @Test
    fun `timeoutMillis ends a body that trickles in, its length declared or not`() {
        endsAtTheDeadline { DripServer("HTTP/1.1 200 OK\r\n\r\n".encodeToByteArray(), factory = tls) }
        val declared = "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".encodeToByteArray()
        endsAtTheDeadline { DripServer(declared, factory = tls) }
    }

    @Test
    fun `timeoutMillis ends a proxy's answer to CONNECT that trickles in`() =
        endsAtTheDeadline(proxied = true) { DripServer("HTTP/1.1 200 OK\r\nX: ".encodeToByteArray()) }

    @Test
    fun `timeoutMillis ends a handshake that trickles in through a proxy's tunnel`() =
        endsAtTheDeadline(proxied = true) { DripServer(DripServer.TLS_RECORD_HEADER, tunnel = true) }

    @Test
    fun `timeoutMillis ends a fetch whose writes the peer blocks`() {
        for (provider in listOf<Provider?>(null, Conscrypt.newProvider())) {
            KeyUpdateServer(tls).use { assertIs<SocketTimeoutException>(fetchOn(provider, it.url, 3_000).thrown) }
        }
        assertNoDeadlineThread()
    }

    @Test
    fun `an interrupt in a blocked handshake is kept, and the fetch still ends at the deadline`() {
        DripServer(DripServer.TLS_RECORD_HEADER, awaitRequest = false).use { server ->
            val outcome = fetchOn(null, server.url) { it.interrupt() }
            assertIs<SocketTimeoutException>(outcome.thrown)
            assertTrue(outcome.interrupted, "the interrupt flag was cleared")
        }
        assertNoDeadlineThread()
    }

    @Test
    fun `a fetch that ends before its deadline leaves no thread behind`() {
        LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
            val fetcher = JdkHttpFetcher.over { TestPki.clientContext(TestPki.recordingTrustManager()).socketFactory }
            assertEquals(200, fetcher.fetch(request(server.url("/ok"), timeoutMillis = 600_000)).status)
        }
        assertNoDeadlineThread()
    }

    /**
     * Asks for TLS 1.3 key updates without end and never reads the client's answers. The client writes one per request
     * from inside its read, so its socket buffers fill and that write blocks, holding the TLS socket's output lock.
     */
    private class KeyUpdateServer(
        factory: ServerSocketFactory,
    ) : AutoCloseable {
        private val server =
            factory.createServerSocket(0, 0, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))) as SSLServerSocket
        private val sockets = ConcurrentLinkedQueue<Socket>()
        val url = "https://127.0.0.1:${server.localPort}/x"

        init {
            server.receiveBufferSize = 1024
            Thread {
                runCatching {
                    while (true) {
                        val socket = server.accept() as SSLSocket
                        sockets.add(socket)
                        // After the handshake, each call sends one KeyUpdate that asks for the client's.
                        while (true) socket.startHandshake()
                    }
                }
            }.apply { isDaemon = true }.start()
        }

        override fun close() {
            server.close()
            // The writer may be blocked under the lock an SSLSocket.close() waits for.
            for (socket in sockets) Thread { runCatching { socket.close() } }.apply { isDaemon = true }.start()
        }
    }

    private class Outcome(
        val thrown: Throwable?,
        val interrupted: Boolean,
    )

    private fun endsAtTheDeadline(
        proxied: Boolean = false,
        server: () -> DripServer,
    ) {
        for (provider in listOf<Provider?>(null, Conscrypt.newProvider())) {
            val label = provider?.name ?: "SunJSSE"
            server().use {
                val outcome =
                    if (proxied) {
                        withProxy(
                            InetSocketAddress("127.0.0.1", it.port),
                        ) { fetchOn(provider, "https://127.0.0.1:9/x") }
                    } else {
                        fetchOn(provider, it.url)
                    }
                assertIs<SocketTimeoutException>(outcome.thrown, label)
            }
        }
        assertNoDeadlineThread()
    }

    /** Runs one fetch with [timeoutMillis] on a thread of its own, which must end within 5 s of it. */
    private fun fetchOn(
        provider: Provider?,
        url: String,
        timeoutMillis: Long = TIMEOUT_MILLIS,
        meanwhile: (Thread) -> Unit = {},
    ): Outcome {
        val trust = TestPki.recordingTrustManager(provider)
        val fetcher = JdkHttpFetcher.over { TestPki.clientContext(trust, provider).socketFactory }
        val outcome = AtomicReference<Outcome>()
        val worker =
            Thread {
                val thrown = runCatching { fetcher.fetch(request(url, timeoutMillis)) }.exceptionOrNull()
                outcome.set(Outcome(thrown, Thread.currentThread().isInterrupted))
            }
        worker.isDaemon = true
        worker.start()
        Thread.sleep(TIMEOUT_MILLIS / 2)
        meanwhile(worker)
        worker.join(timeoutMillis + BOUND_MILLIS)
        assertTrue(!worker.isAlive, "still fetching: " + worker.stackTrace.take(8).joinToString(" < "))
        return outcome.get()
    }

    private fun assertNoDeadlineThread() {
        val until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(BOUND_MILLIS)
        while (Thread.getAllStackTraces().keys.any { it.name == "revokt-fetch-deadline" }) {
            assertTrue(System.nanoTime() < until, "a deadline thread outlived its fetch")
            Thread.sleep(10)
        }
    }

    private fun request(
        url: String,
        timeoutMillis: Long,
    ): FetchRequest =
        FetchRequest
            .Builder()
            .url(url)
            .maxBodyBytes(1024)
            .timeoutMillis(timeoutMillis)
            .build()

    private companion object {
        const val TIMEOUT_MILLIS = 500L
        const val BOUND_MILLIS = 5_000L
    }
}
