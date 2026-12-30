// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.PathReason
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.Verdict
import dev.revokt.jsse.Revokt
import dev.revokt.jsse.RevoktTrustManager
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.ByteArrayInputStream
import java.io.File
import java.lang.reflect.Proxy
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import dev.revokt.Rule as PolicyRule

/**
 * Spec §5.1 step 3 "MTC path", route by route, over BoringSSL's certificates (`corpus/mtc`) and revokt's own verifier,
 * which cannot verify the link of a Merkle Tree Certificate [Robolectric]. A delegate that returns the path stands in
 * for a platform that accepts one ([ExtendedX509Delegate]): only where it hands revokt the path is the certificate
 * recognised, and every other route ends as for any leaf outside the keyability profile. What a real image does is
 * `MtcPlatformDeviceTest`'s.
 */
@RunWith(RobolectricTestRunner::class)
class MtcRouteTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(60)

    private val ca = certificate("ca_cert.pem")
    private val leaf = certificate("cert_33_0.pem")
    private val chain = arrayOf(leaf)
    private val opened = ArrayList<Revokt>()

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    private fun certificate(name: String): X509Certificate {
        val dir = checkNotNull(System.getProperty("revokt.mtcCorpus")) { "revokt.mtcCorpus not set" }
        val pem = File(dir, "boringssl-f24cd3cd/$name").readText()
        val bytes = pem.substring(pem.indexOf("-----BEGIN CERTIFICATE-----")).encodeToByteArray()
        val factory = CertificateFactory.getInstance("X.509")
        return factory.generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
    }

    private fun started(preset: RevoktPolicy = RevoktPolicy.DEFAULT): Revokt =
        Revokt
            .builder()
            .seed(SeedSource.none())
            .storage(RevoktStorage.inMemory())
            .policy(preset.newBuilder().requiredDatasets(emptySet()).build())
            .enforcement(Enforcement.ENFORCE)
            .build()
            .also {
                opened += it
                it.start()
            }

    /** [call] on the trust manager over [delegate]: the rules the evaluation fired. */
    private fun fired(
        delegate: X509TrustManager,
        call: (RevoktTrustManager) -> Unit,
    ): Set<PolicyRule> {
        val revokt = started()
        call(revokt.trustManager(delegate))
        return revokt
            .counters()
            .fired
            .filterValues { it > 0 }
            .keys
    }

    private fun accepting() = ExtendedX509Delegate({ listOf(leaf, ca) }, arrayOf(ca))

    private val withHost: Map<String, (RevoktTrustManager) -> Unit> =
        mapOf(
            "socket" to { it.checkServerTrusted(chain, "UNKNOWN", HandshakingSocket(HOST)) },
            "engine" to { it.checkServerTrusted(chain, "UNKNOWN", engine(HOST)) },
            "3-arg" to { it.checkServerTrusted(chain, "UNKNOWN", HOST) },
        )

    private val withoutHost: Map<String, (RevoktTrustManager) -> Unit> =
        mapOf(
            "socket" to { it.checkServerTrusted(chain, "UNKNOWN", HandshakingSocket(null)) },
            "engine" to { it.checkServerTrusted(chain, "UNKNOWN", engine(null)) },
            "2-arg" to { it.checkServerTrusted(chain, "UNKNOWN") },
        )

    private fun engine(host: String?) =
        SSLContext.getInstance("TLS").apply { init(null, null, null) }.let {
            if (host == null) it.createSSLEngine() else it.createSSLEngine(host, 443)
        }

    @Test
    fun `with a host the platform's path makes it MTC_UNCHECKED, allowed in DEFAULT and rejected in STRICT`() {
        for ((name, call) in withHost) {
            assertEquals(name, setOf(PolicyRule.MTC_UNCHECKED), fired(accepting(), call))
            val strict = started(RevoktPolicy.STRICT).trustManager(accepting())
            val e = assertThrows(name, RevoktCertificateException::class.java) { call(strict) }
            assertEquals(name, PolicyRule.MTC_UNCHECKED, (e.verdict as Verdict.Rejected).rejectingRule)
        }
    }

    @Test
    fun `without a host there is no platform path, and the leaf is PARSE_FAILED`() {
        for ((name, call) in withoutHost) {
            assertEquals(name, setOf(PolicyRule.PARSE_FAILED), fired(accepting(), call))
        }
    }

    @Test
    fun `a plain delegate, and a read of the path that fails, leave the leaf PARSE_FAILED`() {
        val failing = ExtendedX509Delegate({ throw CertificateException("no path") }, arrayOf(ca))
        for (delegate in listOf(PlainDelegate { arrayOf(ca) }, failing)) {
            val fired = fired(delegate, withHost.getValue("engine"))
            assertEquals("$delegate", setOf(PolicyRule.PARSE_FAILED), fired)
        }
    }

    @Test
    fun `evaluate recognises a verifiedPath, and never a presented chain, with its CA or without`() {
        val evaluator = started().evaluator
        val path = listOf(leaf.encoded, ca.encoded)
        val verified = evaluator.evaluate(EvaluationRequest.Builder().verifiedPath(path).build())
        assertEquals(setOf(PolicyRule.MTC_UNCHECKED), verified.firedRules)
        assertNull(verified.path.reason)
        for (presented in listOf(path, path.take(1))) {
            val walked = evaluator.evaluate(EvaluationRequest.Builder().presented(presented).build())
            assertEquals(setOf(PolicyRule.PARSE_FAILED), walked.firedRules)
            assertEquals(PathReason.PRODUCER_UNKEYABLE, walked.path.reason)
        }
    }

    @Test
    fun `the JDK's own trust manager refuses an MTC under a CA it trusts, so revokt never sees one there`() {
        val store = KeyStore.getInstance("PKCS12").apply { load(null, null) }
        store.setCertificateEntry("mtc", ca)
        val factory = TrustManagerFactory.getInstance("PKIX", "SunJSSE").apply { init(store) }
        val manager = factory.trustManagers.filterIsInstance<X509TrustManager>().single()
        assertEquals(listOf(ca), manager.acceptedIssuers.toList())
        assertThrows(CertificateException::class.java) { manager.checkServerTrusted(chain, "UNKNOWN") }
    }

    private companion object {
        const val HOST = "d.example"
    }
}

/** An `SSLSocket` whose handshake session answers [peerHost]; nothing else is used. */
@Suppress("TooManyFunctions") // SSLSocket's abstract members.
private class HandshakingSocket(
    private val peerHost: String?,
) : SSLSocket() {
    override fun getHandshakeSession(): SSLSession =
        Proxy.newProxyInstance(javaClass.classLoader, arrayOf(SSLSession::class.java)) { _, method, _ ->
            if (method.name == "getPeerHost") peerHost else throw UnsupportedOperationException(method.name)
        } as SSLSession

    override fun getSupportedCipherSuites(): Array<String> = emptyArray()

    override fun getEnabledCipherSuites(): Array<String> = emptyArray()

    override fun setEnabledCipherSuites(suites: Array<out String>?) = Unit

    override fun getSupportedProtocols(): Array<String> = emptyArray()

    override fun getEnabledProtocols(): Array<String> = emptyArray()

    override fun setEnabledProtocols(protocols: Array<out String>?) = Unit

    override fun getSession(): SSLSession = error("not used")

    override fun addHandshakeCompletedListener(listener: HandshakeCompletedListener?) = Unit

    override fun removeHandshakeCompletedListener(listener: HandshakeCompletedListener?) = Unit

    override fun startHandshake() = Unit

    override fun setUseClientMode(mode: Boolean) = Unit

    override fun getUseClientMode(): Boolean = true

    override fun setNeedClientAuth(need: Boolean) = Unit

    override fun getNeedClientAuth(): Boolean = false

    override fun setWantClientAuth(want: Boolean) = Unit

    override fun getWantClientAuth(): Boolean = false

    override fun setEnableSessionCreation(flag: Boolean) = Unit

    override fun getEnableSessionCreation(): Boolean = true
}
