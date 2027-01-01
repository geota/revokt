// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.fetch

import dev.revokt.PlatformTrust
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.jsse.GuidePage
import dev.revokt.jsse.JvmPlatformTrust
import dev.revokt.jsse.Revokt
import dev.revokt.testing.FakeRevokt
import dev.revokt.testing.RevokedSerial
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.net.URI
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import javax.net.ssl.X509TrustManager
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

private object HttpClientsGuide : GuidePage("docs/guide/http-clients.md")

/** docs/guide/http-clients.md does what it says for the two clients of the JDK: its Kotlin runs against loopback servers. */
@OptIn(RevoktInternalApi::class, RevoktTestingApi::class)
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class HttpClientsGuideTest {
    private val opened = ArrayList<AutoCloseable>()

    @AfterTest
    fun closeAll() = opened.asReversed().forEach { it.close() }

    /** The JDK's trust, with the test CA in the place of the public roots. */
    private class TestTrust : PlatformTrust by JvmPlatformTrust() {
        override fun defaultDelegate(): X509TrustManager = TestPki.recordingTrustManager()
    }

    private fun revokt(): Revokt =
        FakeRevokt.builder().platformTrust(TestTrust()).build().also {
            opened += it
            it.start()
        }

    private fun server(leaf: TestPki.Leaf): URI =
        LoopbackHttps(leaf, mapOf("/" to respond(200))).also { opened += it }.let { URI(it.url("/")) }

    /** One request with each client of the guide: a new client or connection each time, so none is reused. */
    private val clients: Map<String, (URI, Revokt) -> Int> =
        mapOf(
            "jdk" to { url, revokt ->
                val request = HttpRequest.newBuilder(url).build()
                jdkClient(revokt).send(request, HttpResponse.BodyHandlers.discarding()).statusCode()
            },
            "url" to { url, revokt -> open(url, revokt).run { responseCode.also { disconnect() } } },
        )

    @Test
    fun `every block of the guide is tested Kotlin`() {
        // revokt-netty's GrpcNettyTest runs its two.
        val names = clients.keys + setOf("netty", "grpc")
        assertEquals(names, HttpClientsGuide.snippets.keys)
        assertEquals(names.size, HttpClientsGuide.blocks.size)
        for ((name, both) in HttpClientsGuide.snippets) assertEquals(both.second, both.first, name)
    }

    @Test
    fun `each client connects, refuses the certificate once it is revoked, and resumes no session across that`() {
        for ((name, get) in clients) {
            val revokt = revokt()
            val url = server(TestPki.loopback)
            assertEquals(200, get(url, revokt), name)
            assertEquals(1, revokt.counters().evaluations, name)
            FakeRevokt.setRevoked(revokt, listOf(RevokedSerial.of(TestPki.loopback.certificate, TestPki.ca)))
            val refused = assertFailsWith<IOException>(name) { get(url, revokt) }
            val causes = generateSequence<Throwable>(refused) { it.cause }
            assertTrue(causes.any { it is RevoktCertificateException }, "$name: $refused")
        }
    }

    @Test
    fun `each client checks the host itself`() {
        for ((name, get) in clients) {
            val revokt = revokt()
            assertIs<IOException>(runCatching { get(server(TestPki.wrongHost), revokt) }.exceptionOrNull(), name)
        }
    }
}
