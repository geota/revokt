// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.jsse.fetch

import dev.revokt.Enforcement
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.jsse.CurrentContext
import dev.revokt.jsse.Revokt
import dev.revokt.jsse.RevoktSslContext
import dev.revokt.jsse.sessionView
import dev.revokt.testing.FakeRevokt
import dev.revokt.testing.RevokedSerial
import org.conscrypt.Conscrypt
import org.junit.jupiter.api.Assertions.assertAll
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.function.Executable
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509ExtendedTrustManager
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * TLS session resumption over [Revokt.sslContext] (spec §8 "Resumed sessions", trust-managers.md): a resumed handshake
 * never calls the trust manager, so a session accepted before the data, the policy or the lifecycle changed must not be
 * offered after it. Real loopback handshakes, on TLS 1.2 and 1.3; `evaluations` tells a full handshake from a resumed one.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ResumedSessionTest {
    private val opened = ArrayList<AutoCloseable>()

    @AfterTest
    fun closeAll() = opened.asReversed().forEach { it.close() }

    private fun revokt(enforcement: Enforcement = Enforcement.ENFORCE): Revokt =
        FakeRevokt
            .builder()
            .enforcement(enforcement)
            .build()
            .also { opened += it }

    private fun server(protocol: String): Server = Server(protocol).also { opened += it }

    private fun Revokt.context(): SSLContext = sslContext(TestPki.recordingTrustManager())

    /** Both protocols, whatever the first one's outcome. */
    private fun onEach(test: (String) -> Unit) =
        assertAll(Executable { test("TLSv1.2") }, Executable { test("TLSv1.3") })

    @Test
    fun `with nothing changed a session resumes, on the same context`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val context = revokt.context()
            val server = server(protocol)
            repeat(3) { assertNull(connect(context, server), protocol) }
            assertEquals(1, revokt.status().evaluations, protocol)
        }

    @Test
    fun `a leaf published as revoked is refused, though its session was accepted before`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val context = revokt.context()
            val server = server(protocol)
            assertNull(connect(context, server), protocol)
            FakeRevokt.setRevoked(revokt, listOf(revoked))
            repeat(2) { assertRevoked(connect(context, server), protocol) }
        }

    @Test
    fun `a session made before start is evaluated once started`() =
        onEach { protocol ->
            val revokt = revokt()
            val context = revokt.context()
            val server = server(protocol)
            assertNull(connect(context, server), protocol)
            revokt.start()
            assertNull(connect(context, server), protocol)
            assertEquals(1, revokt.status().evaluations, protocol)
        }

    @Test
    fun `a session accepted under OBSERVE is refused under ENFORCE`() =
        onEach { protocol ->
            val revokt = revokt(Enforcement.OBSERVE).apply { start() }
            FakeRevokt.setRevoked(revokt, listOf(revoked))
            val context = revokt.context()
            val server = server(protocol)
            assertNull(connect(context, server), protocol)
            revokt.enforcement = Enforcement.ENFORCE
            assertRevoked(connect(context, server), protocol)
        }

    @Test
    fun `a session accepted under OFF is refused under ENFORCE`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val context = revokt.context()
            val server = server(protocol)
            assertNull(connect(context, server), protocol)
            FakeRevokt.setRevoked(revokt, listOf(revoked))
            revokt.enforcement = Enforcement.OFF
            assertNull(connect(context, server), protocol)
            revokt.enforcement = Enforcement.ENFORCE
            assertRevoked(connect(context, server), protocol)
        }

    @Test
    fun `a session accepted under one policy is evaluated under the next`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            FakeRevokt.setRevoked(revokt, emptyList())
            val context = revokt.context()
            val server = server(protocol)
            assertNull(connect(context, server), protocol)
            // The leaf carries no SCTs: NO_SCTS, which DEFAULT allows and STRICT rejects.
            revokt.policy =
                RevoktPolicy.STRICT
                    .newBuilder()
                    .requiredDatasets(emptySet())
                    .build()
            assertRevoked(connect(context, server), protocol)
        }

    @Test
    fun `a handshake under way at the change leaves no session the next connection resumes`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val context = revokt.context()
            val server = server(protocol)
            open(context, server).use { socket ->
                // Under TLS 1.3 the server's tickets are read, and their sessions cached, with the first byte below.
                socket.startHandshake()
                FakeRevokt.setRevoked(revokt, listOf(revoked))
                assertEquals(1, socket.inputStream.read(), protocol)
            }
            assertRevoked(connect(context, server), protocol)
        }

    @Test
    fun `a socket factory taken before the change makes the next connection's full handshake`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val factory = revokt.context().socketFactory
            val server = server(protocol)

            fun once(): IOException? =
                attempt { (factory.createSocket(LOOPBACK, server.port) as SSLSocket).also { it.soTimeout = 10_000 } }
            assertNull(once(), protocol)
            assertNull(once(), protocol)
            assertEquals(1, revokt.status().evaluations, protocol)
            FakeRevokt.setRevoked(revokt, listOf(revoked))
            assertRevoked(once(), protocol)
        }

    @Test
    fun `java net http's engines, over one client, do not resume across the change`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val server = server(protocol)
            val client = HttpClient.newBuilder().sslContext(revokt.context()).build()
            val request = HttpRequest.newBuilder(URI("https://127.0.0.1:${server.port}/")).build()

            fun once(): IOException? =
                try {
                    client.send(request, HttpResponse.BodyHandlers.discarding())
                    null
                } catch (e: IOException) {
                    e
                }
            repeat(2) { assertNull(once(), protocol) }
            assertEquals(1, revokt.status().evaluations, protocol)
            FakeRevokt.setRevoked(revokt, listOf(revoked))
            assertRevoked(once(), protocol)
        }

    @Test
    fun `Conscrypt, whose cached sessions cannot be invalidated, resumes none across the change`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val server = server(protocol)
            val manager = revokt.trustManager(NamedAuthType(TestPki.recordingTrustManager()))
            val provided = SSLContext.getInstance("TLS", Conscrypt.newProvider())
            provided.init(null, arrayOf(manager), null)
            val context = RevoktSslContext(CurrentContext(provided, null, arrayOf(manager), revokt::sessionView))
            repeat(2) { assertNull(connect(context, server), protocol) }
            assertEquals(1, revokt.status().evaluations, protocol)
            val sessions = context.clientSessionContext
            val cached = Collections.list(sessions.ids).mapNotNull(sessions::getSession)
            assertTrue(cached.isNotEmpty(), protocol)
            assertFailsWith<UnsupportedOperationException>(protocol) { cached.first().invalidate() }
            FakeRevokt.setRevoked(revokt, listOf(revoked))
            assertRevoked(connect(context, server), protocol)
            assertSame(provided.provider, context.provider)
        }

    @Test
    fun `a context the consumer built around the trust manager still resumes, the residual`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val manager = revokt.trustManager(TestPki.recordingTrustManager())
            val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(manager), null) }
            val server = server(protocol)
            assertNull(connect(context, server), protocol)
            FakeRevokt.setRevoked(revokt, listOf(revoked))
            assertNull(connect(context, server), protocol)
        }

    @Test
    fun `after close a session accepted before it still resumes`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val context = revokt.context()
            val server = server(protocol)
            assertNull(connect(context, server), protocol)
            revokt.close()
            assertNull(connect(context, server), protocol)
            assertEquals(emptyMap(), revokt.status().unevaluated.filterValues { it > 0 }, protocol)
        }

    @Test
    fun `the key managers and the client sessions' limits outlive the change`() =
        onEach { protocol ->
            val revokt = revokt().apply { start() }
            val keys = AskedForAlias()
            val context = revokt.sslContext(TestPki.recordingTrustManager(), arrayOf(keys))
            context.clientSessionContext.sessionTimeout = 600
            context.clientSessionContext.sessionCacheSize = 7
            val server = server(protocol)
            assertNull(connect(context, server), protocol)
            FakeRevokt.setRevoked(revokt, emptyList())
            assertNull(connect(context, server), protocol)
            assertEquals(2, revokt.status().evaluations, protocol)
            assertEquals(2, keys.asked.get(), protocol)
            assertEquals(600, context.clientSessionContext.sessionTimeout, protocol)
            assertEquals(7, context.clientSessionContext.sessionCacheSize, protocol)
        }

    private val revoked = RevokedSerial.of(TestPki.loopback.certificate, TestPki.ca)

    private fun assertRevoked(
        thrown: IOException?,
        protocol: String,
    ) {
        assertNotNull(thrown, "$protocol: accepted")
        val causes = generateSequence<Throwable>(thrown) { it.cause }
        assertTrue(causes.any { it is RevoktCertificateException }, "$protocol: $thrown")
    }

    private fun open(
        context: SSLContext,
        server: Server,
    ): SSLSocket =
        (context.socketFactory.createSocket(LOOPBACK, server.port) as SSLSocket).apply {
            soTimeout = 10_000
            sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        }

    /** One connection, read to its first byte: null, or what it threw. */
    private fun connect(
        context: SSLContext,
        server: Server,
    ): IOException? = attempt { open(context, server) }

    private fun attempt(open: () -> SSLSocket): IOException? =
        try {
            open().use {
                it.startHandshake()
                check(it.inputStream.read() >= 0) { "the server wrote nothing" }
            }
            null
        } catch (e: IOException) {
            e
        }

    /** Asked for a client certificate, it counts the call and has none. */
    private class AskedForAlias : X509ExtendedKeyManager() {
        val asked = AtomicInteger()

        override fun chooseClientAlias(
            keyType: Array<out String>?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String? {
            asked.incrementAndGet()
            return null
        }

        override fun getClientAliases(
            keyType: String?,
            issuers: Array<out Principal>?,
        ): Array<String>? = null

        override fun getServerAliases(
            keyType: String?,
            issuers: Array<out Principal>?,
        ): Array<String>? = null

        override fun chooseServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String? = null

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? = null

        override fun getPrivateKey(alias: String?): PrivateKey? = null
    }

    /** [delegate], called with `UNKNOWN` for Conscrypt's TLS 1.3 authType `GENERIC`, which SunJSSE's refuses. */
    private class NamedAuthType(
        private val delegate: X509ExtendedTrustManager,
    ) : X509ExtendedTrustManager() {
        private fun named(authType: String) = if (authType == "GENERIC") "UNKNOWN" else authType

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
            socket: Socket?,
        ) = delegate.checkServerTrusted(chain, named(authType), socket)

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
            engine: SSLEngine?,
        ) = delegate.checkServerTrusted(chain, named(authType), engine)

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
        ) = delegate.checkServerTrusted(chain, named(authType))

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
            socket: Socket?,
        ) = error("not used")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
            engine: SSLEngine?,
        ) = error("not used")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>,
            authType: String,
        ) = error("not used")

        override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers
    }

    /**
     * A loopback server on [protocol] alone presenting [TestPki.loopback]. Each connection gets byte 1, or, once it has
     * sent a request, an empty HTTP response that closes it.
     */
    private class Server(
        protocol: String,
    ) : AutoCloseable {
        private val workers: ExecutorService =
            Executors.newCachedThreadPool { r -> Thread(r, "resumed-session-server").also { it.isDaemon = true } }
        private val socket =
            (
                TestPki
                    .serverContext(TestPki.loopback)
                    .serverSocketFactory
                    .createServerSocket(0, 50, InetAddress.getByName(LOOPBACK)) as SSLServerSocket
            ).apply {
                enabledProtocols = arrayOf(protocol)
                wantClientAuth = true
            }

        val port: Int get() = socket.localPort

        init {
            workers.execute {
                while (!socket.isClosed) {
                    try {
                        val accepted = socket.accept() as SSLSocket
                        workers.execute { serve(accepted) }
                    } catch (
                        @Suppress("SwallowedException") e: IOException,
                    ) {
                        // The server closing.
                    }
                }
            }
        }

        private fun serve(connection: SSLSocket) {
            try {
                connection.use {
                    it.soTimeout = 10_000
                    it.startHandshake()
                    it.soTimeout = QUIET_MILLIS
                    val request =
                        try {
                            it.inputStream.read()
                        } catch (
                            @Suppress("SwallowedException") e: SocketTimeoutException,
                        ) {
                            NO_REQUEST
                        }
                    it.soTimeout = 10_000
                    if (request == NO_REQUEST) {
                        it.outputStream.write(1)
                    } else {
                        it.outputStream.write(RESPONSE.encodeToByteArray())
                    }
                    it.outputStream.flush()
                    // Until the client closes, so its close_notify is read.
                    it.inputStream.skipToEnd()
                }
            } catch (
                @Suppress("SwallowedException") e: IOException,
            ) {
                // A client that refused the chain.
            }
        }

        override fun close() {
            socket.close()
            workers.shutdownNow()
        }
    }

    private companion object {
        fun InputStream.skipToEnd() {
            while (read() >= 0) continue
        }

        const val LOOPBACK = "127.0.0.1"
        const val QUIET_MILLIS = 100
        const val NO_REQUEST = -2
        const val RESPONSE = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    }
}
