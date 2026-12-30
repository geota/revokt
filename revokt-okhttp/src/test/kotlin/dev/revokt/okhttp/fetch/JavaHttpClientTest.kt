// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp.fetch

import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import okhttp3.Protocol
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.Timeout
import java.net.InetAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * The JDK's `HttpClient`, which Ktor's Java engine runs, over HTTP/2 (spec §5.1 "Shared connections"). It is here because
 * this module's tests have an HTTP/2 server; `RevoktKtorJavaTest` has the same over HTTP/1.1.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class JavaHttpClientTest {
    @Test
    fun `a second host on the same address and certificate gets an HTTP2 connection and an evaluation of its own`() {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .build()
        val server = MockWebServer()
        server.useHttps(TestPki.serverContext(TestPki.bothLoopbacks).socketFactory, false)
        server.protocols = listOf(Protocol.HTTP_2, Protocol.HTTP_1_1)
        repeat(4) { server.enqueue(MockResponse().setBody("ok")) }
        server.start(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), 0)
        val revokt =
            Revokt
                .builder()
                .channel(CrliteChannel.COMPAT)
                .seed(SeedSource.none())
                .enforcement(Enforcement.ENFORCE)
                .policy(policy)
                .build()
        try {
            revokt.start()
            val client = HttpClient.newBuilder().sslContext(revokt.sslContext(TestPki.recordingTrustManager())).build()
            for (path in listOf("/1", "/2")) {
                for (host in listOf("127.0.0.1", "localhost")) {
                    val request = HttpRequest.newBuilder(URI("https://$host:${server.port}$path")).build()
                    val response = client.send(request, HttpResponse.BodyHandlers.ofString())
                    assertEquals("ok", response.body())
                    assertEquals(HttpClient.Version.HTTP_2, response.version())
                }
            }
            val requests = List(4) { assertNotNull(server.takeRequest(10, TimeUnit.SECONDS)) }
            assertEquals(
                listOf("/1" to 0, "/1" to 0, "/2" to 1, "/2" to 1),
                requests.map { it.path to it.sequenceNumber },
                "a connection for each host, used again",
            )
            assertEquals(2L, revokt.counters().evaluations)
        } finally {
            revokt.close()
            server.shutdown()
        }
    }
}
