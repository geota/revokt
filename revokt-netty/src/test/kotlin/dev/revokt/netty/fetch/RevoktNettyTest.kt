// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.netty.fetch

import dev.revokt.PathReason
import dev.revokt.Rule
import dev.revokt.jsse.Revokt
import dev.revokt.netty.nettySslContext
import io.netty.buffer.ByteBufAllocator
import io.netty.handler.ssl.ClientAuth
import org.conscrypt.Conscrypt
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.IOException
import java.net.Socket
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Collections
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The Netty binding (spec §4; test-plan.md `RevoktNettyTest`) over a loopback TLS server presenting [TestPki]'s leaf and
 * CA, and a delegate that trusts that CA alone. `test` runs it on Netty 4.1, `testNetty42` on 4.2.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktNettyTest {
    private val opened = ArrayList<AutoCloseable>()

    @AfterTest
    fun closeAll(): Unit = opened.asReversed().forEach { it.close() }

    private fun <T : AutoCloseable> track(value: T): T = value.also { opened += it }

    private fun started(revokt: Revokt = instance()): Revokt = track(revokt).also { it.start() }

    @Test
    fun `a rejected leaf fails the handshake under ENFORCE, and nothing reaches the server`() {
        val server = track(Loopback())
        val ssl = started(rejecting()).nettySslContext(TestPki.recordingTrustManager())
        val thrown = assertFailsWith<SSLException> { server.connect(ssl) }
        val verdict = assertNotNull(revoktCause(thrown)?.verdict, "$thrown")
        assertEquals(Rule.NO_ISSUER, verdict.rejectingRule)
        assertEquals(PathReason.PLATFORM_ONLY, verdict.path.reason)
        assertEquals(0, server.requests.get())
    }

    @Test
    fun `an accepted leaf connects, through the SSLEngine overload`() {
        val server = track(Loopback())
        val revokt = started()
        val delegate = TestPki.recordingTrustManager()
        server.connect(revokt.nettySslContext(delegate))
        assertEquals(1, server.requests.get())
        assertEquals(1L, revokt.counters().evaluations)
        // Flow step 1 calls the delegate's overload of the same shape (spec §5.1).
        assertEquals(listOf(RecordingTrustManager.ENGINE), delegate.overloads.toList())
    }

    @Test
    fun `a certificate for another host fails the handshake`() {
        val server = track(Loopback(TestPki.serverContext(TestPki.wrongHost)))
        val revokt = started()
        val ssl = revokt.nettySslContext(TestPki.recordingTrustManager())
        assertFailsWith<SSLException> { server.connect(ssl) }
        assertEquals(0, server.requests.get())
        assertEquals(0L, revokt.counters().evaluations, "the platform's check refused it, before revokt's")
    }

    @Test
    fun `an engine made without a host fails the handshake`() {
        val server = track(Loopback())
        val ssl = started().nettySslContext(TestPki.recordingTrustManager())
        assertFailsWith<SSLException> { server.connect(ssl, host = null) }
        assertEquals(0, server.requests.get())
        // The same server and context with the host: what failed is the missing host.
        server.connect(ssl)
    }

    @Test
    fun `every way to make an engine has the host check on`() {
        val ssl = started().nettySslContext(TestPki.recordingTrustManager())
        val alloc = ByteBufAllocator.DEFAULT
        val direct = Runnable::run
        val engines =
            listOf(
                ssl.newEngine(alloc),
                ssl.newEngine(alloc, "a.example", 443),
                ssl.newHandler(alloc).engine(),
                ssl.newHandler(alloc, "a.example", 443).engine(),
                ssl.newHandler(alloc, direct).engine(),
                ssl.newHandler(alloc, "a.example", 443, direct).engine(),
            )
        assertEquals(List(6) { "HTTPS" }, engines.map { it.sslParameters.endpointIdentificationAlgorithm })
    }

    @Test
    fun `a condition on the host refuses the host the handler names, and no other`() {
        val server = track(Loopback(TestPki.serverContext(TestPki.bothLoopbacks)))
        val ssl = started(instance(refusingHost("localhost"))).nettySslContext(TestPki.recordingTrustManager())
        server.connect(ssl, "127.0.0.1")
        val thrown = assertFailsWith<SSLException> { server.connect(ssl, "localhost") }
        assertEquals(Rule.DISTRUST_CONDITION, revoktCause(thrown)?.verdict?.rejectingRule, "$thrown")
        assertEquals(1, server.requests.get())
    }

    @Test
    fun `a session accepted before a policy change is not resumed after it`() {
        val server = track(Loopback(TestPki.serverContext(TestPki.bothLoopbacks)))
        val revokt = started()
        val delegate = TestPki.recordingTrustManager()
        val ssl = revokt.nettySslContext(delegate)
        server.connect(ssl, "localhost")
        server.connect(ssl, "localhost")
        // The control: the second connection did resume, and no trust manager saw it.
        assertEquals(1, delegate.serverChecks.size)
        revokt.policy = refusingHost("localhost")
        val thrown = assertFailsWith<SSLException> { server.connect(ssl, "localhost") }
        assertEquals(Rule.DISTRUST_CONDITION, revoktCause(thrown)?.verdict?.rejectingRule, "$thrown")
        assertEquals(2, server.requests.get())
    }

    @Test
    fun `a session another client left after refusing its host is not resumed, with Conscrypt the default provider`() {
        val server = track(Loopback(TestPki.serverContext(TestPki.wrongHost), tlsVersion = "TLSv1.2"))
        val revokt = started()
        val delegate = TestPki.recordingTrustManager()
        // As OkHttp does: a handshake with no endpoint identification, and the host check after it.
        val (other, ssl) = withConscrypt { revokt.sslContext(delegate) to revokt.nettySslContext(delegate) }
        assertEquals("Conscrypt", other.provider.name)
        (other.socketFactory.createSocket("127.0.0.1", server.port) as SSLSocket).use { it.startHandshake() }
        assertEquals(1, delegate.serverChecks.size)
        assertFailsWith<SSLException> { server.connect(ssl) }
        assertEquals(0, server.requests.get())
    }

    @Test
    fun `a null delegate is revokt's trustManager and adds no trust manager`(
        @TempDir dir: File,
    ) {
        // The platform's default delegate is the JVM's default trust store, here the test CA's for this instance: its
        // JvmPlatformTrust reads the store when the default trust manager is first made, under the properties below.
        val revokt = withTestCaAsPlatformTrust(dir) { track(instance()).also { it.trustManager } }
        revokt.start()
        val before = revokt.counters().trustManagerCount
        track(Loopback()).connect(revokt.nettySslContext())
        assertEquals(before, revokt.counters().trustManagerCount)
        assertEquals(1L, revokt.counters().evaluations)
    }

    @Test
    fun `an explicit delegate is one further trust manager, and one the registry refuses throws`() {
        val revokt = started()
        val before = revokt.counters().trustManagerCount
        val delegate = TestPki.recordingTrustManager()
        val first = revokt.nettySslContext(delegate)
        val second = revokt.nettySslContext(delegate)
        assertEquals(before + 1, revokt.counters().trustManagerCount)
        val server = track(Loopback())
        server.connect(first)
        server.connect(second)
        assertEquals(2, delegate.serverChecks.size, "each context has its own sessions")

        val plain = object : X509TrustManager by TestPki.recordingTrustManager() {}
        val thrown = assertFailsWith<IllegalArgumentException> { revokt.nettySslContext(plain) }
        assertTrue("X509ExtendedTrustManager" in thrown.message.orEmpty(), "${thrown.message}")
    }

    @Test
    fun `the key managers answer a server that asks for a client certificate`() {
        val clients = ClientCertificates()
        val server = track(Loopback(TestPki.serverContext(TestPki.loopback, clients), clientAuth = ClientAuth.REQUIRE))
        val revokt = started()
        val delegate = TestPki.recordingTrustManager()
        assertFailsWith<IOException> { server.connect(revokt.nettySslContext(delegate)) }
        assertEquals(0, server.requests.get())
        server.connect(revokt.nettySslContext(delegate, TestPki.keyManagers(TestPki.bothLoopbacks)))
        assertEquals(listOf(TestPki.bothLoopbacks.certificate), clients.seen.toList())
    }

    @Test
    fun `the protocols are offered through ALPN, and a server that picks none is accepted`() {
        val revokt = started()
        val delegate = TestPki.recordingTrustManager()
        val both = revokt.nettySslContext(delegate, applicationProtocols = listOf("h2", "http/1.1"))
        assertEquals("h2", track(Loopback(protocols = listOf("h2"))).connect(both).protocol)
        assertEquals("http/1.1", track(Loopback(protocols = listOf("http/1.1"))).connect(both).protocol)
        assertNull(track(Loopback()).connect(both).protocol)
        assertNull(track(Loopback(protocols = listOf("h2"))).connect(revokt.nettySslContext(delegate)).protocol)
        assertEquals(listOf("h2", "http/1.1"), both.applicationProtocolNegotiator().protocols())
    }

    /** [block] with Conscrypt the JVM's default TLS provider, as an app that installs it has: the contexts it makes are its. */
    private fun <T> withConscrypt(block: () -> T): T {
        val provider = Conscrypt.newProvider()
        Security.insertProviderAt(provider, 1)
        try {
            return block()
        } finally {
            Security.removeProvider(provider.name)
        }
    }

    /** The server's trust manager: it takes any client certificate and records it. */
    private class ClientCertificates : X509ExtendedTrustManager() {
        val seen: MutableList<X509Certificate> = Collections.synchronizedList(ArrayList())

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
        ) {
            seen += chain[0]
        }

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
            socket: Socket?,
        ): Unit = checkClientTrusted(chain, authType)

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
            engine: SSLEngine?,
        ): Unit = checkClientTrusted(chain, authType)

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
        ): Unit = error("a server")

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
            socket: Socket?,
        ): Unit = error("a server")

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
            engine: SSLEngine?,
        ): Unit = error("a server")

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}
