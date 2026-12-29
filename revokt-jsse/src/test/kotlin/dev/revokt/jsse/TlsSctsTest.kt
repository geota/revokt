// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CtStatus
import dev.revokt.EvaluationRequest
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.HttpFetcher
import dev.revokt.Outcome
import dev.revokt.PlatformTrust
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SystemAnchors
import dev.revokt.Verdict
import org.conscrypt.Conscrypt
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.net.InetAddress
import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * A server that sends its SCTs in the TLS extension alone (spec §5.7, row 9; trust-managers.md "The SCTs of the TLS
 * extension"). Conscrypt sends, asks for and keeps the extension, but shows it to no app, so the caller here reads its
 * session by reflection, in place of a TLS stack that shows it.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class TlsSctsTest : CtFixtures() {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun closeAll() = opened.forEach { it.close() }

    private val platform = platform(root)
    private val issuing = ca("Issuing CA", root)
    private val leaf = leaf(issuing)
    private val chain = listOf(leaf, issuing.certificate)

    /** The JDK's trust manager under Conscrypt's TLS: the JDK does not know the key exchange name Conscrypt gives. */
    private val validates =
        object : X509TrustManager by platform {
            override fun checkServerTrusted(
                chain: Array<X509Certificate>,
                authType: String,
            ) = platform.checkServerTrusted(chain, "UNKNOWN")
        }

    /** `STRICT`, but for what CRLite cannot say of an invented CA, and the age of the committed seed. */
    private val strict =
        RevoktPolicy.STRICT
            .newBuilder()
            .rule(Rule.NOT_ENROLLED, Outcome.ALLOW)
            .rule(Rule.NO_SCTS, Outcome.ALLOW)
            .rule(Rule.STALE, Outcome.ALLOW)
            .rule(Rule.ISSUER_UNKNOWN_TO_MOZILLA, Outcome.ALLOW)
            .build()

    /** A started instance with the log list, over a platform that ships [root]. */
    private fun revokt(policy: RevoktPolicy = strict): Revokt =
        bare()
            .seed(ScriptedSeed({ TestSeed.bytes }).source)
            .remoteSettings(TestSeed.remoteSettings)
            .http(HttpFetcher { throw IOException("offline") })
            .policy(policy)
            .also {
                it.platformTrust =
                    object : PlatformTrust by JvmPlatformTrust() {
                        override fun defaultDelegate(): X509TrustManager = platform

                        override fun systemAnchors() = SystemAnchors.of(listOf(root.certificate), complete = true)
                    }
                it.pollTimer = PollTimer { _, _, _ -> null }
            }.build()
            .also {
                opened += it
                it.start()
                it.publishLogs()
            }

    private fun Verdict.ct() = findings.filterIsInstance<Finding.Ct>().singleOrNull()?.status

    /** Conscrypt's own settings of the sockets that [factory] makes. */
    private fun settings(factory: Any): Any =
        factory.javaClass
            .getDeclaredField("sslParameters")
            .apply { isAccessible = true }
            .get(factory)

    private fun Any.call(
        name: String,
        type: Class<*>,
        value: Any,
    ) {
        javaClass
            .getDeclaredMethod(name, type)
            .apply { isAccessible = true }
            .invoke(this, value)
    }

    /** The extension's list as [session] got it; empty when the server sent none. */
    private fun received(session: SSLSession): ByteArray {
        val declared = Class.forName("org.conscrypt.ConscryptSession")
        val getter = declared.getDeclaredMethod("getPeerSignedCertificateTimestamp").apply { isAccessible = true }
        // The socket hands out a wrapper; the session under it has the list.
        val inner =
            if (declared.isInstance(session)) {
                session
            } else {
                Conscrypt::class.java.classLoader
                    .loadClass(session.javaClass.name)
                    .getDeclaredField("delegate")
                    .apply { isAccessible = true }
                    .get(session)
            }
        return getter.invoke(inner) as ByteArray? ?: ByteArray(0)
    }

    /** A Conscrypt server that presents [chain] and sends [scts] in the extension, to a client that asks. */
    private fun conscryptServer(
        scts: ByteArray?,
        block: (Int) -> Unit,
    ) {
        val store = KeyStore.getInstance("PKCS12").apply { load(null) }
        store.setKeyEntry("leaf", leafKeys.private, CharArray(0), chain.toTypedArray())
        val keys =
            KeyManagerFactory
                .getInstance(
                    KeyManagerFactory.getDefaultAlgorithm(),
                ).apply { init(store, CharArray(0)) }
        val context =
            SSLContext
                .getInstance(
                    "TLS",
                    Conscrypt.newProvider(),
                ).apply { init(keys.keyManagers, null, null) }
        val factory = context.serverSocketFactory
        scts?.let { settings(factory).call("setSCTExtension", ByteArray::class.java, it) }
        val loopback = InetAddress.getByName("localhost")
        (factory.createServerSocket(0, 50, loopback) as SSLServerSocket).use { server ->
            val accepting =
                thread(isDaemon = true) {
                    while (!server.isClosed) {
                        try {
                            (server.accept() as SSLSocket).use {
                                it.soTimeout = TIMEOUT_MILLIS
                                it.startHandshake()
                                it.outputStream.write(1)
                                it.outputStream.flush()
                                it.inputStream.read()
                            }
                        } catch (_: IOException) {
                            // A refused handshake, or the closed server.
                        }
                    }
                }
            block(server.localPort)
            server.close()
            accepting.join(TIMEOUT_MILLIS.toLong())
        }
    }

    private class Seen(
        val presented: List<ByteArray>,
        val scts: ByteArray,
    )

    /** What an app whose TLS stack shows the extension has once its platform accepted the chain at [port]. */
    private fun handshake(port: Int): Seen {
        val context =
            SSLContext
                .getInstance(
                    "TLS",
                    Conscrypt.newProvider(),
                ).apply { init(null, arrayOf(validates), null) }
        val factory = context.socketFactory
        settings(factory).call("setCTVerificationEnabled", Boolean::class.java, true)
        return (factory.createSocket("localhost", port) as SSLSocket).use {
            it.soTimeout = TIMEOUT_MILLIS
            it.startHandshake()
            assertEquals(1, it.inputStream.read())
            Seen(it.session.peerCertificates.map { c -> c.encoded }, received(it.session))
        }
    }

    private fun Seen.asked(): List<EvaluationRequest> {
        val both = EvaluationRequest.Builder().host("localhost").tlsScts(scts)
        return listOf(
            both.presented(presented).build(),
            EvaluationRequest
                .Builder()
                .host("localhost")
                .tlsScts(scts)
                .verifiedPath(presented + root.certificate.encoded)
                .build(),
        )
    }

    @Test
    fun `a caller that sees the extension gets CT's answer for a server that sends its SCTs only there`() {
        val revokt = revokt()
        val good = tlsList(leaf)
        conscryptServer(good) { port ->
            val seen = handshake(port)
            assertContentEquals(good, seen.scts, "as sent")
            for (request in seen.asked()) {
                val v = assertIs<Verdict.Accepted>(revokt.evaluator.evaluate(request))
                assertEquals(CtStatus.MET, v.ct())
            }
        }
        for ((name, scts) in mapOf("none sent" to null, "another leaf's" to tlsList(leaf(issuing)))) {
            conscryptServer(scts) { port ->
                for (request in handshake(port).asked()) {
                    val v = assertIs<Verdict.Rejected>(revokt.evaluator.evaluate(request), name)
                    assertEquals(CtStatus.NOT_MET to Rule.CT, v.ct() to v.rule, name)
                }
            }
        }
    }

    @Test
    fun `revokt's trust manager cannot see them, says so, and is exempt by host`() {
        conscryptServer(tlsList(leaf)) { port ->
            val revokt = revokt()
            val v = assertIs<Verdict.Rejected>(revokt.evaluate(chain, "localhost"))
            assertEquals(CtStatus.TLS_SCTS_NOT_OBSERVED to Rule.CT_UNVERIFIED, v.ct() to v.rule)
            assertNotNull(connect(revokt.sslContext(), port), "refused")
            val exempt =
                strict.newBuilder().exempt(
                    Rule.CT_UNVERIFIED,
                    Exemption.hostIn(listOf("localhost", "127.0.0.1")),
                )
            assertNull(connect(revokt(exempt.build()).sslContext(), port), "accepted")
        }
    }
}
