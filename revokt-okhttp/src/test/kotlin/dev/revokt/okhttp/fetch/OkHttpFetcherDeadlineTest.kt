// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp.fetch

import dev.revokt.FetchRequest
import dev.revokt.RevoktInternalApi
import dev.revokt.okhttp.OkHttpFetcher
import okhttp3.OkHttpClient
import java.io.IOException
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * `FetchRequest.timeoutMillis` ends the whole of an `OkHttpFetcher` fetch (spec §3 `HttpFetcher`, §4 `http`), against
 * peers that keep sending and so never let a read time out; `JdkHttpFetcherDeadlineTest`'s rows on OkHttp's call timeout.
 */
@OptIn(RevoktInternalApi::class)
class OkHttpFetcherDeadlineTest {
    private val tls = TestPki.serverContext(TestPki.loopback).serverSocketFactory

    @Test
    fun `timeoutMillis ends a handshake that trickles in`() =
        endsAtTheDeadline(DripServer(DripServer.TLS_RECORD_HEADER, awaitRequest = false))

    @Test
    fun `timeoutMillis ends response headers that trickle in`() =
        endsAtTheDeadline(DripServer("HTTP/1.1 200 OK\r\nX: ".encodeToByteArray(), factory = tls))

    @Test
    fun `timeoutMillis ends a gzip header that never ends, trickled or flooded`() {
        val gzip = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".encodeToByteArray() + DripServer.GZIP_FILE_NAME
        endsAtTheDeadline(DripServer(gzip, factory = tls))
        endsAtTheDeadline(DripServer(gzip, ByteArray(8192) { 'a'.code.toByte() }, gapMillis = 0, factory = tls))
    }

    /** Runs one fetch with a 500 ms timeout on a thread of its own, which must end within 5 s of a server that drips. */
    private fun endsAtTheDeadline(server: DripServer) {
        val trust = TestPki.recordingTrustManager()
        val base = OkHttpClient.Builder().sslSocketFactory(TestPki.clientContext(trust).socketFactory, trust).build()
        val request =
            FetchRequest
                .Builder()
                .url(server.url)
                .maxBodyBytes(1024)
                .timeoutMillis(500)
                .build()
        val thrown = AtomicReference<Throwable?>()
        val worker = Thread { thrown.set(runCatching { OkHttpFetcher(base).fetch(request) }.exceptionOrNull()) }
        worker.isDaemon = true
        server.use {
            worker.start()
            worker.join(5_000)
            assertTrue(!worker.isAlive, "still fetching: " + worker.stackTrace.take(8).joinToString(" < "))
            assertTrue(thrown.get() is IOException, "threw ${thrown.get()}")
        }
    }
}
