// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.preload

import dev.revokt.RevoktLimits
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.parse.TestDer
import okio.ByteString.Companion.toByteString
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * Spec §7.4 "The preload set": each record's body read with the x5u body reader, kept when it holds exactly one
 * `CERTIFICATE` block whose DER is read as a presented candidate is (`MAX_CERT_BYTES`, the parser, §9.2 strict DER),
 * and the preload keys the `SHA-256(rawSpki)` of those kept. Placeholder certificates only.
 */
class PreloadSetTest {
    private val cap = RevoktLimits.MAX_X5U_BYTES
    private val a = TestCert(subject = TestCert.name("Placeholder Intermediate CA A")).der
    private val b =
        TestCert(
            subject = TestCert.name("Placeholder Intermediate CA B"),
            spki =
                TestDer.seq(
                    TestDer.seq(TestDer.oid("1.2.840.10045.2.1"), TestDer.oid("1.2.840.10045.3.1.7")),
                    TestDer.tlv(0x03, TestDer.bytes(0x00, 0x04, 0x09, 0x09)),
                ),
        ).der

    private fun pem(
        vararg ders: ByteArray,
        begin: String = "-----BEGIN CERTIFICATE-----",
    ): ByteArray =
        ders
            .joinToString("") {
                "$begin\r\n" + Base64.getMimeEncoder(64, "\r\n".toByteArray()).encodeToString(it) +
                    "\r\n-----END CERTIFICATE-----\r\n"
            }.encodeToByteArray()

    private fun keyOf(der: ByteArray) =
        (CertificateParser.parse(der) as CertificateParse.Parsed)
            .certificate
            .rawSpki()
            .toByteString()
            .sha256()

    @Test
    fun `a body of one certificate block is kept, a space after the BEGIN line included`() {
        assertContentEquals(a, PreloadSet.certificate(pem(a), cap))
        assertContentEquals(a, PreloadSet.certificate(pem(a, begin = "-----BEGIN CERTIFICATE----- "), cap))
        // Text outside the block and another known label's block are skipped, as the x5u reader skips them.
        val noisy =
            "Subject: placeholder\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n".encodeToByteArray() +
                pem(a)
        assertContentEquals(a, PreloadSet.certificate(noisy, cap))
    }

    @Test
    fun `two blocks, none, an unreadable or over-cap body, an unparseable or non-strict certificate are left out`() {
        val notDer = TestCert(outerAlgorithm = TestDer.seq(TestDer.oid("1.2.840.10045.4.3.3"))).der
        val oversize = ByteArray(RevoktLimits.MAX_CERT_BYTES + 1)
        for (body in listOf(
            pem(a, b),
            "no block".encodeToByteArray(),
            "-----BEGIN CERTIFICATE-----\nAAA*\n-----END CERTIFICATE-----\n".encodeToByteArray(),
            pem(TestDer.seq()),
            pem(notDer),
            pem(oversize),
            a,
        )) {
            assertNull(PreloadSet.certificate(body, cap), body.decodeToString())
        }
        assertNull(PreloadSet.certificate(pem(a), pem(a).size - 1L))
        // A certificate over MAX_CERT_BYTES in a body the cap admits.
        assertNull(PreloadSet.certificate(pem(oversize), Long.MAX_VALUE))
    }

    @Test
    fun `the set keeps certificates in record order, keys them by SHA-256 of the raw SPKI and counts the rest`() {
        val set = PreloadSet.build("1792587631204", listOf(pem(b), pem(a, b), pem(a), ByteArray(0)), cap)
        assertEquals("1792587631204", set.generationId)
        assertEquals(2, set.certificates.size)
        assertContentEquals(b, set.certificates[0])
        assertContentEquals(a, set.certificates[1])
        assertEquals(setOf(keyOf(b), keyOf(a)), set.keys)
        assertEquals(2, set.leftOut)
    }

    /** A strict-DER certificate padded with a non-critical extension of [padding] octets, under an unknown OID. */
    private fun padded(padding: Int): ByteArray =
        TestCert(
            subject = TestCert.name("Placeholder Intermediate CA P"),
            extensions =
                listOf(
                    TestDer.extension("2.5.29.19", TestDer.seq(), critical = true),
                    TestDer.extension("1.3.6.1.4.1.99999.1", TestDer.tlv(0x04, ByteArray(padding))),
                ),
        ).der

    @Test
    fun `a well-formed certificate over MAX_CERT_BYTES is left out, and one at the cap is kept`() {
        val cap = RevoktLimits.MAX_CERT_BYTES
        val base = padded(0).size
        // Each wrapper's length grows with the padding; search for the paddings that land at the cap and one over.
        val at = (cap - base - 64..cap - base).last { padded(it).size <= cap }
        val atCap = padded(at)
        val over = padded(at + 1)
        assertEquals(true, atCap.size <= cap && over.size > cap, "${atCap.size}, ${over.size}")
        assertContentEquals(atCap, PreloadSet.certificate(pem(atCap), Long.MAX_VALUE))
        assertNull(PreloadSet.certificate(pem(over), Long.MAX_VALUE))
    }
}
