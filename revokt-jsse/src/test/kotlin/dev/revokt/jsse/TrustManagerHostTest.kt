// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.DistrustCondition
import dev.revokt.EvaluationRequest
import dev.revokt.Finding
import dev.revokt.RevoktCertificateException
import dev.revokt.Rule
import dev.revokt.Verdict
import org.junit.jupiter.api.Timeout
import java.net.InetAddress
import java.net.Socket
import java.security.cert.X509Certificate
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull

/** Spec §4.1 "The host": the host each trust-manager overload, evaluation and handshake gives a condition. */
@Timeout(value = 300, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class TrustManagerHostTest : EvidenceFixtures() {
    private val issuer = ca("Issuing CA", root)
    private val chain = listOf(leaf(issuer), issuer.certificate)
    private val served = chain.toTypedArray()

    /** The JDK's check without the parts that need a handshake. */
    private class Shapeless(
        private val inner: X509ExtendedTrustManager,
    ) : X509ExtendedTrustManager() {
        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = inner.checkServerTrusted(chain, authType)

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = inner.checkServerTrusted(chain, authType)

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = inner.checkServerTrusted(chain, authType)

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = error("a client")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = error("a client")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = error("a client")

        override fun getAcceptedIssuers(): Array<X509Certificate> = inner.acceptedIssuers
    }

    private val platform = platform(root)

    /** `!cert.isIssuer && host.dns == "api.example.com"`. */
    private val api = condition("""[["api.example.com"]]""", "8")

    /** `!cert.isIssuer && !dnsWithin(host.dns, "example.com")`. */
    private val outside = condition("""[["*.example.com"]]""", "4")

    private fun condition(
        hosts: String,
        distrusts: String,
    ): DistrustCondition =
        DistrustCondition.parse(
            """{"conditionFormat":1,"facts":1,"expression":"host",""" +
                """"axes":{"cert.isIssuer":[false,true],"host.dns":$hosts},"distrusts":"$distrusts"}""",
        )

    private fun <T> under(
        condition: DistrustCondition,
        block: (Revokt) -> T,
    ): T =
        started(null).use { revokt ->
            revokt.policy =
                revokt.policy
                    .newBuilder()
                    .distrustWhen(condition)
                    .build()
            block(revokt)
        }

    /** Null for an accepted chain, else whether the one finding rested on an unknown value. */
    private fun rested(verdict: Verdict): Boolean? {
        if (verdict is Verdict.Accepted) return null
        assertEquals(setOf(Rule.DISTRUST_CONDITION), verdict.firedRules)
        return verdict.findings
            .filterIsInstance<Finding.DistrustedCertificate>()
            .single()
            .restedOnUnknown
    }

    private fun rested(call: () -> Unit): Boolean? =
        try {
            call()
            null
        } catch (e: RevoktCertificateException) {
            rested(assertNotNull(e.verdict))
        }

    private val context = SSLContext.getInstance("TLS").apply { init(null, null, null) }

    private fun assertAnswers(
        expected: List<Boolean?>,
        name: String,
        call: (Revokt, RevoktTrustManager) -> Boolean?,
    ) {
        val answers =
            listOf(api, outside).map { condition ->
                under(condition) { call(it, it.trustManager(Shapeless(platform))) }
            }
        assertEquals(expected, answers, name)
    }

    @Test
    fun `every overload that names no host is judged as any host`() {
        val any = listOf(true, true)
        val calls =
            mapOf<String, (RevoktTrustManager) -> Unit>(
                "2-arg" to { it.checkServerTrusted(served, "UNKNOWN") },
                "no socket" to { it.checkServerTrusted(served, "UNKNOWN", null as Socket?) },
                "a plain socket" to { it.checkServerTrusted(served, "UNKNOWN", Socket()) },
                "a socket with no handshake" to
                    { it.checkServerTrusted(served, "UNKNOWN", context.socketFactory.createSocket()) },
                "no engine" to { it.checkServerTrusted(served, "UNKNOWN", null as SSLEngine?) },
                "an engine without a peer" to { it.checkServerTrusted(served, "UNKNOWN", context.createSSLEngine()) },
                "3-arg, no host" to { it.checkServerTrusted(served, "UNKNOWN", null as String?) },
                "3-arg, an empty host" to { it.checkServerTrusted(served, "UNKNOWN", "") },
                "3-arg, a host and port" to { it.checkServerTrusted(served, "UNKNOWN", "api.example.com:443") },
            )
        for ((name, call) in calls) assertAnswers(any, name) { _, manager -> rested { call(manager) } }
        assertAnswers(any, "Revokt.evaluate") { revokt, _ -> rested(revokt.evaluate(chain, null, platform)) }
        assertAnswers(any, "EvaluationRequest") { revokt, _ -> rested(revokt.evaluator.evaluate(request(null))) }
    }

    private fun request(host: String?): EvaluationRequest =
        EvaluationRequest
            .Builder()
            .verifiedPath((chain + root.certificate).map { it.encoded })
            .host(host)
            .build()

    @Test
    fun `every overload that names a host is judged as that one`() {
        for ((host, expected) in mapOf(
            "API.Example.com." to listOf(false, null),
            "www.example.com" to listOf(null, null),
            "evilexample.com" to listOf(null, false),
            "192.0.2.1" to listOf(null, false),
            "[2001:db8::1]" to listOf(null, false),
        )) {
            assertAnswers(expected, "engine, $host") { _, manager ->
                rested { manager.checkServerTrusted(served, "UNKNOWN", context.createSSLEngine(host, 443)) }
            }
            assertAnswers(expected, "3-arg, $host") { _, manager ->
                rested { manager.checkServerTrusted(served, "UNKNOWN", host) }
            }
            assertAnswers(expected, "evaluate, $host") { revokt, _ -> rested(revokt.evaluate(chain, host, platform)) }
            assertAnswers(expected, "EvaluationRequest, $host") { revokt, _ ->
                rested(revokt.evaluator.evaluate(request(host)))
            }
        }
    }

    /** A handshake over a socket made for [peer] that sends [sni]; its context, and the session's own SNI once it is done. */
    private fun handshake(
        context: SSLContext,
        port: Int,
        peer: String,
        sni: String,
        identification: String?,
    ): List<String> {
        val plain = Socket(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port)
        return (context.socketFactory.createSocket(plain, peer, port, true) as SSLSocket).use {
            it.soTimeout = TIMEOUT_MILLIS
            it.sslParameters =
                it.sslParameters.apply {
                    serverNames = listOf(SNIHostName(sni))
                    endpointIdentificationAlgorithm = identification
                }
            it.startHandshake()
            (it.session as ExtendedSSLSession).requestedServerNames.map { name -> (name as SNIHostName).asciiName }
        }
    }

    @Test
    fun `where the peer host, the SNI and the certificate's name differ, a condition is asked about the peer host`() {
        // With identification the JDK takes the SNI's name, which the certificate has, and never the peer host's.
        for ((sni, identification) in listOf("www.example.com" to null, "localhost" to "HTTPS")) {
            for ((named, expected) in listOf(
                "api.example.com" to false,
                "www.example.com" to null,
                "localhost" to null,
            )) {
                under(condition("""[["$named"]]""", "8")) { revokt ->
                    val context = revokt.sslContext(platform)
                    serving(chain) { port ->
                        if (expected == null) {
                            assertEquals(listOf(sni), handshake(context, port, "api.example.com", sni, identification))
                        } else {
                            val e =
                                assertFailsWith<SSLException>(named) {
                                    handshake(context, port, "api.example.com", sni, identification)
                                }
                            val cause = generateSequence<Throwable>(e) { it.cause }
                            val refused = cause.filterIsInstance<RevoktCertificateException>().first()
                            assertEquals(expected, rested(assertNotNull(refused.verdict)), "$named, $sni")
                        }
                    }
                }
            }
        }
    }

    @Test
    fun `a handshake is judged by the host the socket was made for, not by its certificate or its address`() {
        fun failure(
            condition: DistrustCondition,
            host: String,
        ): SSLException? =
            under(condition) { revokt ->
                var thrown: SSLException? = null
                serving(chain) { port ->
                    val plain = Socket(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port)
                    val factory = revokt.sslContext(platform).socketFactory
                    (factory.createSocket(plain, host, port, true) as SSLSocket).use {
                        it.soTimeout = TIMEOUT_MILLIS
                        try {
                            it.startHandshake()
                        } catch (e: SSLException) {
                            thrown = e
                        }
                    }
                }
                thrown
            }

        fun answer(
            condition: DistrustCondition,
            host: String,
        ): Boolean? {
            val causes = generateSequence<Throwable>(failure(condition, host) ?: return null) { it.cause }
            return rested(assertNotNull(causes.filterIsInstance<RevoktCertificateException>().first().verdict))
        }
        for ((host, expected) in mapOf(
            "api.example.com" to listOf(false, null),
            "www.example.com" to listOf(null, null),
            // The certificate's own name and address.
            "localhost" to listOf(null, false),
            "127.0.0.1" to listOf(null, false),
        )) {
            assertEquals(expected, listOf(api, outside).map { answer(it, host) }, host)
        }
    }
}
