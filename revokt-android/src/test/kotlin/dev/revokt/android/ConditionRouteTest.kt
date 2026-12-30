// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import dev.revokt.DistrustCondition
import dev.revokt.Finding
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.Verdict
import dev.revokt.jsse.Revokt
import dev.revokt.jsse.RevoktTrustManager
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager
import dev.revokt.Rule as PolicyRule

/**
 * Spec §4.1 "On Android" through a trust manager and real certificates: which delegate calls a policy with a condition
 * makes about another path, from the engine and 3-arg overloads. What the answers decide is `ConditionPlatformPathTest`'s.
 */
@RunWith(RobolectricTestRunner::class)
class ConditionRouteTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    private val opened = ArrayList<Revokt>()

    @After
    fun closeAll() = opened.forEach { it.close() }

    private val pki = RealPki()
    private val weak = pki.root("P-256 root")
    private val strong = pki.root("P-384 root", RealPki.newKeys("secp384r1"))
    private val ca = pki.issue("CA", weak, ca = true, keys = RealPki.newKeys("secp384r1"))
    private val cross = pki.issue(ca, strong)
    private val leaf = pki.issue(HOST, ca, ca = false)
    private val chain = arrayOf(leaf.x509, ca.x509, cross.x509)
    private val first = listOf(leaf.x509, ca.x509, weak.x509)
    private val other = listOf(leaf.x509, cross.x509, strong.x509)

    private val condition =
        DistrustCondition.parse(
            """{"conditionFormat":1,"facts":1,"expression":"P-256 issuers",""" +
                """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true]},"distrusts":"4"}""",
        )

    private fun delegate(accepts: Boolean) =
        AnsweringDelegate(arrayOf(weak.x509, strong.x509)) { asked ->
            when {
                asked == chain.toList() -> first
                accepts -> asked
                else -> throw CertificateException("another host's anchors")
            }
        }

    private fun trustManager(
        delegate: AnsweringDelegate,
        condition: DistrustCondition?,
    ): RevoktTrustManager {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .distrustWhen(condition)
                .build()
        val revokt =
            Revokt
                .builder()
                .seed(SeedSource.none())
                .storage(RevoktStorage.inMemory())
                .policy(policy)
                .build()
        opened += revokt
        revokt.start()
        return revokt.trustManager(delegate)
    }

    private val overloads: Map<String, (RevoktTrustManager) -> Unit> =
        mapOf(
            "engine" to {
                val context = SSLContext.getInstance("TLS").apply { init(null, null, null) }
                it.checkServerTrusted(chain, "UNKNOWN", context.createSSLEngine(HOST, 443))
            },
            "3-arg" to { it.checkServerTrusted(chain, "UNKNOWN", HOST) },
        )

    @Test
    fun `another path the platform verifies for the host is accepted, with one more call`() {
        for ((name, call) in overloads) {
            val delegate = delegate(accepts = true)
            call(trustManager(delegate, condition))
            assertEquals(name, listOf(HOST to chain.toList(), HOST to other), delegate.calls)
        }
    }

    @Test
    fun `another path the platform refuses leaves the chain rejected by DISTRUST_CONDITION, with no retry`() {
        for ((name, call) in overloads) {
            val delegate = delegate(accepts = false)
            val manager = trustManager(delegate, condition)
            val e = assertThrows(name, RevoktCertificateException::class.java) { call(manager) }
            assertEquals(name, PolicyRule.DISTRUST_CONDITION, (e.verdict as Verdict.Rejected).rejectingRule)
            assertEquals(name, listOf(HOST to chain.toList(), HOST to other), delegate.calls)
        }
    }

    @Test
    fun `a delegate that named the presented chain's path and none for another leaves the chain rejected`() {
        // At no host decision step 4 does not run, and flow step 1's list has shown that the delegate names its path.
        val hostless =
            "3-arg, no host" to { manager: RevoktTrustManager ->
                manager.checkServerTrusted(chain, "UNKNOWN", null as String?)
                Unit
            }
        for ((name, call) in overloads + hostless) {
            val delegate =
                AnsweringDelegate(arrayOf(weak.x509, strong.x509)) {
                    first.takeIf { _ ->
                        it == chain.toList()
                    }
                }
            val manager = trustManager(delegate, condition)
            val e = assertThrows(name, RevoktCertificateException::class.java) { call(manager) }
            assertEquals(name, PolicyRule.DISTRUST_CONDITION, (e.verdict as Verdict.Rejected).rejectingRule)
            // The walk's own first path, at no host, is asked about too.
            val asked = listOf(chain.toList(), other) + listOf(first).filter { name == hostless.first }
            assertEquals(name, asked, delegate.calls.map { it.second })
        }
    }

    @Test
    fun `without a condition the platform is asked about the presented chain alone`() {
        for ((name, call) in overloads) {
            val delegate = delegate(accepts = false)
            call(trustManager(delegate, null))
            assertEquals(name, listOf(HOST to chain.toList()), delegate.calls)
        }
    }

    @Test
    fun `a condition on the host is asked about the overload's host, and any where there is none`() {
        val hostless =
            "3-arg, no host" to { manager: RevoktTrustManager ->
                manager.checkServerTrusted(chain, "UNKNOWN", null as String?)
                Unit
            }
        val twoArg = "2-arg" to { manager: RevoktTrustManager -> manager.checkServerTrusted(chain, "UNKNOWN") }
        for ((name, call) in overloads + hostless + twoArg) {
            val named = name in overloads
            for (host in listOf(HOST, "other.example")) {
                val onHost =
                    DistrustCondition.parse(
                        """{"conditionFormat":1,"facts":1,"expression":"one host",""" +
                            """"axes":{"cert.isIssuer":[false,true],"host.dns":[["$host"]]},"distrusts":"8"}""",
                    )
                val manager = trustManager(delegate(accepts = true), onHost)
                if (named && host != HOST) {
                    call(manager)
                    continue
                }
                val e = assertThrows("$name, $host", RevoktCertificateException::class.java) { call(manager) }
                val found = checkNotNull(e.verdict).findings.filterIsInstance<Finding.DistrustedCertificate>()
                assertEquals("$name, $host", listOf(!named), found.map { it.restedOnUnknown })
            }
        }
    }

    private companion object {
        const val HOST = "h.example"
    }
}

/**
 * A platform whose 3-arg call answers with [answer]'s path for the certificates it is given. Top level and public in
 * bytecode, or `X509TrustManagerExtensions` could not call it.
 */
internal class AnsweringDelegate(
    private val anchors: Array<X509Certificate>,
    private val answer: (List<X509Certificate>) -> List<X509Certificate>?,
) : X509ExtendedTrustManager() {
    val calls = ArrayList<Pair<String?, List<X509Certificate>>>()

    @Suppress("unused") // X509TrustManagerExtensions finds it by reflection.
    fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        host: String?,
    ): List<X509Certificate>? {
        check(authType == "UNKNOWN")
        calls += host to chain.toList()
        return answer(chain.toList())
    }

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ) = Unit

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ) = Unit

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ) = Unit

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = throw CertificateException("no client certificates")

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ): Unit = throw CertificateException("no client certificates")

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ): Unit = throw CertificateException("no client certificates")

    override fun getAcceptedIssuers(): Array<X509Certificate> = anchors
}
