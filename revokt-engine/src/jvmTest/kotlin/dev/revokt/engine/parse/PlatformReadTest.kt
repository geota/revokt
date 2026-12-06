// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.DerClause
import dev.revokt.FakeX509Certificate
import dev.revokt.ParseReason
import dev.revokt.PkixPki
import dev.revokt.RevoktLimits
import dev.revokt.engine.parse.producer.ProducerCorpus
import dev.revokt.engine.runtime.PlatformCertificates
import java.security.cert.CertificateEncodingException
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Spec §5.3 and test-plan.md §9.2 on [PlatformRead] and the trust manager's presented chain: each platform certificate
 * is read as its `getEncoded()` and parsed once, as it is, whichever provider made the object. A parse failure fails the
 * certificate, as in webpki and mozilla::pkix: the bytes are never rebuilt from `getTBSCertificate()` and
 * `getSignature()`, whose calls each test counts.
 */
class PlatformReadTest {
    private var getterCalls = 0

    /** A platform certificate whose `getEncoded()` is [encoded], with [real]'s TBS and signature behind the getters. */
    private fun platform(
        encoded: ByteArray,
        real: X509Certificate = PkixPki.root("Read Root").x509,
    ) = FakeX509Certificate(
        { encoded },
        tbs = { real.tbsCertificate.also { getterCalls++ } },
        sig = { real.signature.also { getterCalls++ } },
    )

    /** The chain holding [certificate] alone, read and parsed. */
    private fun read(certificate: X509Certificate): Pair<ByteArray, CertificateParse> {
        val chain = PlatformCertificates(listOf(certificate))
        val parse = chain.parse(0)
        assertTrue(chain.wasRead(0))
        assertSame(chain.bytes(0), chain.unparsedBytes(0), "one array, read or not")
        return chain.bytes(0) to parse
    }

    private fun failed(
        parse: CertificateParse,
        reason: ParseReason,
    ) = assertEquals(reason, assertIs<CertificateParse.Failed>(parse).reason)

    @Test
    fun `read a certificate revokt parses is read as getEncoded`() {
        val x509 = PkixPki.root("Read Root").x509
        val (bytes, parse) = read(x509)
        assertContentEquals(x509.encoded, bytes)
        assertIs<CertificateParse.Parsed>(parse)
    }

    @Test
    fun `read a strict-DER getEncoded that is not a Certificate stays PARSE_FAILED(STRUCTURE), never rebuilt`() {
        // One nested in another SEQUENCE: grammar only (ADR-0001), so decide gives a leaf PARSE_FAILED(STRUCTURE) and
        // drops an issuer.
        val encoded = TestDer.seq(checkNotNull(PkixPki.root("Read Root").x509.encoded))
        assertNull(StrictDer.encodingViolation(encoded))
        val (bytes, parse) = read(platform(encoded))
        assertSame(encoded, bytes)
        failed(parse, ParseReason.STRUCTURE)
        assertEquals(0, getterCalls)
    }

    @Test
    fun `read a getEncoded with bytes after its Certificate is read as it is`() {
        // A non-JDK X509Certificate may keep them; the JDK's getEncoded() drops them. Either way they are SHAPE (NOT_DER).
        val encoded = checkNotNull(PkixPki.root("Read Root Trailing").x509.encoded) + byteArrayOf(0x05, 0x00)
        assertEquals(DerClause.SHAPE, StrictDer.encodingViolation(encoded))
        val (bytes, parse) = read(platform(encoded))
        assertSame(encoded, bytes)
        failed(parse, ParseReason.STRUCTURE)
        assertEquals(0, getterCalls)
    }

    @Test
    fun `read a getEncoded that is not strict DER is read as it is`() {
        // The JDK accepts an indefinite TBS; decide rejects it as NOT_DER (§5.1 step 3), and a candidate is skipped.
        val indefinite =
            ProducerCorpus.inputs.first { it.name == "envelope/letsencrypt.org-1/tbs-indefinite-serial-81" }.der
        val x509 = PkixPki.x509(indefinite)
        assertEquals(DerClause.HEADER, StrictDer.encodingViolation(x509.encoded))
        val (bytes, parse) = read(x509)
        assertContentEquals(x509.encoded, bytes)
        failed(parse, ParseReason.STRUCTURE)
    }

    @Test
    fun `read an oversize getEncoded is OVERSIZE, parsed as it is`() {
        val oversize = ByteArray(RevoktLimits.MAX_CERT_BYTES + 1)
        val (bytes, parse) = read(platform(oversize))
        assertSame(oversize, bytes)
        failed(parse, ParseReason.OVERSIZE)
        assertEquals(0, getterCalls)
    }

    @Test
    fun `read getEncoded throwing or null has no bytes at all`() {
        for (x509 in listOf(
            FakeX509Certificate(encoded = { throw CertificateEncodingException("x") }),
            FakeX509Certificate(encoded = { null }),
        )) {
            assertNull(PlatformRead.encoded(x509))
            val chain = PlatformCertificates(listOf(x509))
            assertEquals(0, chain.bytes(0).size)
            failed(chain.parse(0), ParseReason.STRUCTURE)
        }
    }

    @Test
    fun `read an interrupt from getEncoded keeps the flag`() {
        try {
            assertNull(PlatformRead.encoded(FakeX509Certificate(encoded = { throw InterruptedException() })))
            assertTrue(Thread.interrupted())
        } finally {
            Thread.interrupted()
        }
    }
}
