// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import dev.revokt.DistrustCondition
import dev.revokt.Exemption
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.lang.reflect.InvocationTargetException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Provider
import java.security.Security
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import dev.revokt.Rule as PolicyRule

/** Spec §4.1 through a trust manager against a CA that signs what is not strict DER, and roots revokt cannot place. */
@RunWith(RobolectricTestRunner::class)
class ConditionAttackRouteTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    private val pki = RealPki()
    private val weak = pki.root("P-256 root")
    private val strong = pki.root("P-384 root", RealPki.newKeys("secp384r1"))

    /** P-256 issuers, under every root or those the platform ships. */
    private fun condition(everyRoot: Boolean) =
        DistrustCondition.parse(
            """{"conditionFormat":1,"facts":1,"expression":"P-256 issuers",""" +
                if (everyRoot) {
                    """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true]},"distrusts":"4"}"""
                } else {
                    """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},"distrusts":"10"}"""
                },
        )

    /** The rules that fire for [chain], none where it is accepted, null where the platform refuses it; [started] runs between `start()` and the call. */
    private fun rules(
        delegate: X509TrustManager,
        condition: DistrustCondition,
        chain: List<X509Certificate>,
        exempt: X509Certificate? = null,
        started: () -> Unit = {},
    ): Set<PolicyRule>? {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .distrustWhen(condition)
                .apply {
                    exempt?.let {
                        exempt(
                            PolicyRule.DISTRUST_CONDITION,
                            Exemption.anchorCertIn(listOf(sha256(it.encoded))),
                        )
                    }
                }.build()
        val revokt =
            Revokt
                .builder()
                .seed(SeedSource.none())
                .storage(RevoktStorage.inMemory())
                .policy(policy)
                .build()
        return revokt.use {
            it.start()
            val manager = it.trustManager(delegate)
            started()
            try {
                manager.checkServerTrusted(chain.toTypedArray(), "UNKNOWN", HOST)
                emptySet()
            } catch (e: RevoktCertificateException) {
                checkNotNull(e.verdict).firedRules
            } catch (_: CertificateException) {
                null
            }
        }
    }

    /** Robolectric's Conscrypt, by reflection: it is on the runtime class path only. */
    private val conscrypt: Provider by lazy {
        val builder = Class.forName("org.conscrypt.Conscrypt").getMethod("newProviderBuilder").invoke(null)
        val type = Class.forName("org.conscrypt.Conscrypt\$ProviderBuilder")
        type.getMethod("provideTrustManager", Boolean::class.javaPrimitiveType).invoke(builder, true)
        type.getMethod("build").invoke(builder) as Provider
    }

    /** Conscrypt for a host that trusts [weak] alone, where the base configuration trusts [strong] too. */
    private fun perHost(): AnsweringDelegate {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
        store.setCertificateEntry("weak", weak.x509)
        val own =
            TrustManagerFactory
                .getInstance("PKIX", conscrypt)
                .apply { init(store) }
                .trustManagers
                .single()
        val verify =
            own.javaClass.getMethod(
                "checkServerTrusted",
                Array<X509Certificate>::class.java,
                String::class.java,
                String::class.java,
            )
        return AnsweringDelegate(arrayOf(weak.x509, strong.x509)) {
            try {
                (verify.invoke(own, it.toTypedArray(), "UNKNOWN", HOST) as List<*>).map { c -> c as X509Certificate }
            } catch (e: InvocationTargetException) {
                throw e.targetException
            }
        }
    }

    private fun tlvs(der: ByteArray): List<ByteArray> {
        // The offset of the contents and their length, of the TLV at [at].
        fun header(at: Int): Pair<Int, Int> {
            val first = der[at + 1].toInt() and 0xff
            if (first < 0x80) return at + 2 to first
            val octets = first and 0x7f
            return at + 2 + octets to (0 until octets).fold(0) { n, k -> n shl 8 or (der[at + 2 + k].toInt() and 0xff) }
        }
        val out = ArrayList<ByteArray>()
        var at = header(0).first
        while (at < der.size) {
            val (start, length) = header(at)
            out += der.copyOfRange(at, start + length)
            at = start + length
        }
        return out
    }

    /**
     * [der] signed again by [weak], the key a condition distrusts, over contents Conscrypt reads and strict DER does not
     * allow. What is outside the signature does not serve: Conscrypt refuses such a copy or writes it out as DER.
     */
    private fun variants(der: ByteArray): Map<String, ByteArray> {
        val (tbs, algorithm, _) = tlvs(der)
        val parts = tlvs(tbs)

        fun extensions(
            critical: Int,
            keyUsage: ByteArray,
        ): ByteArray {
            val isCa = RealPki.tlv(4, RealPki.seq(RealPki.tlv(1, byteArrayOf(-1))))
            val constraints =
                RealPki.seq(RealPki.oid("2.5.29.19"), RealPki.tlv(1, byteArrayOf(critical.toByte())), isCa)
            return RealPki.tlv(0xa3, RealPki.seq(constraints, keyUsage))
        }

        fun signed(
            at: Int,
            value: ByteArray,
        ): ByteArray {
            val body = RealPki.seq(*parts.mapIndexed { k, part -> if (k == at) value else part }.toTypedArray())
            val signature =
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(weak.keys.private)
                    update(body)
                    sign()
                }
            return RealPki.seq(body, algorithm, RealPki.tlv(3, byteArrayOf(0) + signature))
        }

        fun keyUsage(bits: Int) =
            RealPki.seq(RealPki.oid("2.5.29.15"), RealPki.tlv(4, byteArrayOf(3, 2, 1, bits.toByte())))
        return mapOf(
            "strict" to signed(EXTENSIONS, extensions(0xff, keyUsage(0x06))),
            "padding bits" to signed(EXTENSIONS, extensions(0xff, keyUsage(0x07))),
            "a BOOLEAN of 1" to signed(EXTENSIONS, extensions(1, keyUsage(0x06))),
        )
    }

    @Test
    fun `a CA certificate that is not strict DER does not move the answer to a path Conscrypt refuses for the host`() {
        val ca = pki.issue("CA", weak, ca = true, keys = RealPki.newKeys("secp384r1"))
        val cross = pki.issue(ca, strong)
        val leaf = pki.issue(HOST, ca, ca = false)
        val both = condition(everyRoot = true)
        val factory = CertificateFactory.getInstance("X.509", conscrypt)
        for ((name, der) in variants(ca.der)) {
            val copy = factory.generateCertificate(der.inputStream()) as X509Certificate
            val rule = if (name == "strict") PolicyRule.DISTRUST_CONDITION else PolicyRule.DISTRUST_CONDITION_UNCHECKED
            assertEquals(name, setOf(rule), rules(perHost(), both, listOf(leaf.x509, copy, cross.x509)))
        }
    }

    private fun withStore(
        entries: Map<String, X509Certificate?>,
        block: () -> Unit,
    ) {
        CaStoreSpi.entries = entries
        val provider =
            object : Provider("TestCaStore", 1.0, "test") {
                init {
                    put("KeyStore.AndroidCAStore", CaStoreSpi::class.java.name)
                }
            }
        Security.addProvider(provider)
        try {
            block()
        } finally {
            Security.removeProvider(provider.name)
        }
    }

    @Test
    fun `a path without its root, or to a root shipped since the snapshot, is not under an added root`() {
        val ca = pki.issue("P-256 CA", strong, ca = true)
        val chain = listOf(pki.issue(HOST, ca, ca = false).x509, ca.x509)
        val system = condition(everyRoot = false)
        val rejected = setOf(PolicyRule.DISTRUST_CONDITION)
        withStore(mapOf("system:1" to strong.x509)) {
            assertEquals(rejected, rules(AnsweringDelegate(arrayOf(strong.x509)) { it + strong.x509 }, system, chain))
            val open = rejected + PolicyRule.DISTRUST_CONDITION_UNCHECKED
            assertEquals(open, rules(AnsweringDelegate(arrayOf(strong.x509)) { it }, system, chain))
        }
        val since = AnsweringDelegate(arrayOf(weak.x509)) { it + strong.x509 }
        withStore(mapOf("system:9" to weak.x509)) {
            val fired =
                rules(since, system, chain) {
                    CaStoreSpi.entries = mapOf("system:9" to weak.x509, "system:1" to strong.x509)
                }
            assertEquals(rejected, fired)
        }
        withStore(mapOf("system:9" to weak.x509)) {
            assertEquals("an anchor of the snapshot", emptySet<PolicyRule>(), rules(added(), system, chain))
        }
    }

    @Test
    fun `an anchor of one host's configuration can be rejected as a shipped root, until the app exempts it`() {
        val chain = listOf(pki.issue(HOST, weak, ca = false).x509)
        val delegate = AnsweringDelegate(arrayOf(strong.x509)) { it + weak.x509 }
        withStore(mapOf("system:1" to strong.x509)) {
            val system = condition(everyRoot = false)
            assertEquals(setOf(PolicyRule.DISTRUST_CONDITION), rules(delegate, system, chain))
            assertEquals(emptySet<PolicyRule>(), rules(delegate, system, chain, exempt = weak.x509))
        }
    }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun added() = AnsweringDelegate(arrayOf(weak.x509, strong.x509)) { it + strong.x509 }

    private companion object {
        const val HOST = "h.example"

        /** The place of the extensions in the TBSCertificate. */
        const val EXTENSIONS = 7
    }
}
