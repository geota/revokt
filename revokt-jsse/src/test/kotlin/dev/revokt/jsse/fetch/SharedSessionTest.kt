// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.fetch

import dev.revokt.jsse.Revokt
import dev.revokt.testing.FakeRevokt
import org.conscrypt.Conscrypt
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.Security
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * A session one client accepted is no other client's (spec trust-managers.md "A session another client accepted"): a
 * resumed handshake checks nothing, and Conscrypt resumes one made without a host check for an engine that asks for it.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class SharedSessionTest {
    private val opened = ArrayList<AutoCloseable>()

    @AfterTest
    fun closeAll() = opened.asReversed().forEach { it.close() }

    /** [block] with Conscrypt the JVM's default TLS provider: the contexts it makes are Conscrypt's. */
    private fun <T> withConscrypt(block: () -> T): T {
        val provider = Conscrypt.newProvider()
        Security.insertProviderAt(provider, 1)
        try {
            return block()
        } finally {
            Security.removeProvider(provider.name)
        }
    }

    /** A handshake as OkHttp's: no endpoint identification, the host being checked after it. */
    private fun handshake(
        context: SSLContext,
        url: URI,
    ) {
        (context.socketFactory.createSocket(url.host, url.port) as SSLSocket).use {
            it.enabledProtocols = arrayOf(TLS12)
            it.startHandshake()
        }
    }

    private fun get(
        context: SSLContext,
        url: URI,
    ): Int {
        val parameters = SSLParameters().apply { protocols = arrayOf(TLS12) }
        val client =
            HttpClient
                .newBuilder()
                .sslContext(context)
                .sslParameters(parameters)
                .build()
        return client.send(HttpRequest.newBuilder(url).build(), HttpResponse.BodyHandlers.discarding()).statusCode()
    }

    @Test
    fun `java net http refuses a wrong host whose session another client left, with Conscrypt the default provider`() {
        val revokt: Revokt = FakeRevokt.builder().build().also { opened += it }
        revokt.start()
        val server = LoopbackHttps(TestPki.wrongHost, mapOf("/" to respond(200))).also { opened += it }
        val url = URI(server.url("/"))
        val delegate = TestPki.recordingTrustManager()
        val (other, own) = withConscrypt { revokt.sslContext(delegate) to revokt.sslContext(delegate) }
        assertEquals("Conscrypt", own.provider.name)
        handshake(other, url)
        assertFailsWith<IOException> { get(own, url) }
        assertEquals(0, server.hits("/"))
        // The control: through the context that holds the session, the request reaches the server.
        assertEquals(200, get(other, url))
    }

    private companion object {
        const val TLS12 = "TLSv1.2"
    }
}
