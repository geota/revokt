// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktTestingApi::class)

package dev.revokt.jsse

import dev.revokt.PathStatus
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import org.junit.jupiter.api.Timeout
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Spec §4.2 over the JDK's own `PKIX` trust manager and SunJSSE handshakes: a server under a dated root writes the unsigned
 * envelope of its CA certificate so that it is not strict DER, which the JDK takes, beside an expired certificate of
 * the same CA under a root with no date.
 */
@Timeout(value = 300, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class DistrustEvidenceTest : EvidenceFixtures() {
    private val other = ca("Other Root", null)
    private val issuing = ca("Issuing CA", root)
    private val platform = platform(root, other)
    private val leaf = leaf(issuing)
    private val old = ca(issuing.name, other, keys = issuing.keys, days = EXPIRED).certificate

    /** [cert] with the length of its signature's BIT STRING in more octets than DER allows; no signed byte changes. */
    private fun loose(cert: X509Certificate): X509Certificate {
        val content = byteArrayOf(0) + cert.signature
        val body = cert.encoded.let { it.copyOfRange(it.size - Der.tlv(0x03, content).size, it.size) }
        val before = cert.tbsCertificate + algorithm(cert)
        val length = ByteArray(4) { (content.size shr (24 - 8 * it)).toByte() }
        assertEquals(Der.tlv(0x03, content).toList(), body.toList())
        val der = Der.seq(before, byteArrayOf(0x03, 0x84.toByte()) + length + content)
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    /** The outer `signatureAlgorithm`: what stands between the TBS and the signature. */
    private fun algorithm(cert: X509Certificate): ByteArray {
        val der = cert.encoded
        val end = der.size - Der.tlv(0x03, byteArrayOf(0) + cert.signature).size
        val signing = if (cert.sigAlgName.endsWith("ECDSA")) Signing.ECDSA else Signing.RSA
        return der.copyOfRange(end - signing.algorithm.size, end)
    }

    private fun dated(vararg roots: Ca): Revokt {
        val anchors =
            roots
                .map {
                    sha256(
                        it.keys.public.encoded,
                    ).joinToString("") { b -> "%02x".format(b) }
                }.sorted()
                .joinToString {
                    """{"spkiSha256":"$it","distrustAfter":1732924800}"""
                }
        val file = """{"distrustFormat":1,"date":"2026.12.28","inputs":[],"anchors":[$anchors]}"""
        return withBundled("revokt/distrust.json", file.encodeToByteArray()) { started(null) }
    }

    @Test
    fun `an expired certificate does not hide a dated root above one that is not strict DER`() {
        val hidden = loose(issuing.certificate)
        dated(root).use { revokt ->
            for (chain in listOf(listOf(leaf, hidden, old), listOf(leaf, old, hidden))) {
                assertTrue(accepts(platform, chain))
                val v = assertIs<Verdict.Rejected>(revokt.evaluate(chain, null, platform))
                assertEquals(PathStatus.NOT_DER, v.path.status)
                assertEquals(setOf(Rule.NOT_DER, Rule.DISTRUST_AFTER_UNCHECKED), v.firedRules)
                val case = Case("not strict DER", chain, PathStatus.NOT_DER)
                assertRefused(listOf(revokt.sslContext(platform)), case, platform)
            }
            // The honest chain is rejected for its date.
            val honest = listOf(leaf, issuing.certificate, old)
            assertEquals(
                setOf(Rule.DISTRUST_AFTER),
                assertIs<Verdict.Rejected>(revokt.evaluate(honest, null, platform)).firedRules,
            )
        }
    }
}
