// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.RevoktTestingApi
import dev.revokt.VerifyResult
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The kit's own DER reader and writer (spec §3: built from revokt's public API only), checked against the JDK's
 * `X509Certificate`, an independent reader; the walker and generator themselves are tested in revokt-engine, against
 * revokt's parser (#391).
 */
@OptIn(RevoktTestingApi::class)
@Timeout(60)
class KitTest {
    private companion object {
        const val KEY_IDENTIFIER = 0x80
    }

    private fun jdk(der: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate

    @Test
    fun `CertSlice reads the fields the JDK reads from every generated certificate, AKI and TBS signature included`() {
        var akis = 0
        for (seed in 0L until 20) {
            val world = ChainGenerator.generate(seed, listOf(Recover(0, 0), Stuff(3, related = true)))
            for (spec in world.specs) {
                val slice = checkNotNull(CertSlice.of(spec.der)) { "seed $seed: ${spec.subject}" }
                val x509 = jdk(spec.der)
                assertContentEquals(x509.tbsCertificate, slice.tbs)
                assertContentEquals(x509.signature, slice.signature)
                assertContentEquals(x509.subjectX500Principal.encoded, slice.subject)
                assertContentEquals(x509.issuerX500Principal.encoded, slice.issuer)
                assertContentEquals(spec.key.spki, slice.spki)
                val ski = x509.getExtensionValue(Der.SUBJECT_KEY_IDENTIFIER)
                assertEquals(ski != null, slice.ski != null)
                if (ski != null) assertContentEquals(spec.key.keyIdentifier, slice.ski)
                // The JDK's extnValue is the OCTET STRING around the AuthorityKeyIdentifier SEQUENCE.
                val aki =
                    x509.getExtensionValue(Der.AUTHORITY_KEY_IDENTIFIER)?.let { ext ->
                        val octets = DerReader(ext, 0, ext.size).read(Der.OCTET_STRING).children()
                        octets
                            .read(Der.SEQUENCE)
                            .children()
                            .read(KEY_IDENTIFIER)
                            .content()
                    }
                assertEquals(aki != null, slice.akiKeyId != null)
                if (aki != null) {
                    akis++
                    assertContentEquals(aki, slice.akiKeyId)
                    assertContentEquals(checkNotNull(spec.signer).keyIdentifier, slice.akiKeyId)
                }
                assertEquals(x509.sigAlgOID, SymVerifier.algorithmOid(slice.tbsSigAlg)?.first)
                assertContentEquals(DerWriter.seq(DerWriter.oid(spec.sigOid)), slice.tbsSigAlg)
            }
        }
        assertTrue(akis > 0, "no generated certificate carried an AKI")
    }

    @Test
    fun `CertSlice and the reader reject what is not one DER certificate`() {
        val der = ChainGenerator.generate(1).presented[0]
        assertNull(CertSlice.of(der + byteArrayOf(0)), "trailing byte")
        assertNull(CertSlice.of(der.copyOf(der.size - 1)), "truncated")
        assertNull(CertSlice.of(byteArrayOf(0x30, 0x80.toByte(), 0, 0)), "indefinite length")
        assertNull(CertSlice.of(byteArrayOf(0x3f, 0x01, 0x00)), "high-tag-number form")
        assertNull(CertSlice.of(ByteArray(0)), "empty")
        assertNull(CertSlice.of(ByteArray(262_145) { 0x30 }), "over the certificate cap")
    }

    @Test
    fun `SymVerifier matches its links and the probe's OIDs, and CertId and KeyId compare by content`() {
        val tbs = byteArrayOf(1, 2, 3)
        val key = SymKey(worldSeed = 7, ordinal = 0)
        val sigAlg = DerWriter.seq(DerWriter.oid(SymOids.SIGNATURE))
        val v = SymVerifier(setOf(CertId.of(tbs.copyOf()) to KeyId.of(key.spki.copyOf())), SymOids.UNSUPPORTED)
        assertEquals(VerifyResult.VERIFIED, v.verify(sigAlg, key.spki, tbs, ByteArray(0)))
        assertEquals(VerifyResult.INVALID, v.verify(sigAlg, SymKey(7, 1).spki, tbs, ByteArray(0)))
        val unsupportedSig = DerWriter.seq(DerWriter.oid(SymOids.UNSUPPORTED_SIGNATURE))
        assertEquals(VerifyResult.UNSUPPORTED, v.verify(unsupportedSig, key.spki, tbs, ByteArray(0)))
        val curve = SymKey(7, 0, curveOid = SymOids.UNSUPPORTED_CURVE).spki
        assertEquals(listOf(SymOids.KEY, SymOids.UNSUPPORTED_CURVE), SymVerifier.spkiOids(curve))
        assertEquals(VerifyResult.UNSUPPORTED, v.verify(sigAlg, curve, tbs, ByteArray(0)))
        assertEquals(VerifyResult.INVALID, v.verify(byteArrayOf(0x30), byteArrayOf(0x05), tbs, ByteArray(0)))
        assertEquals(KeyId.of(key.spki), KeyId.of(key.spki.copyOf()))
        assertEquals(KeyId.of(key.spki).hashCode(), KeyId.of(key.spki.copyOf()).hashCode())
        assertNotEquals(CertId.of(tbs), CertId.of(byteArrayOf(1, 2)))
        assertEquals(key.hex, KeyId.of(key.spki).hex)
        assertEquals("KeyId(${key.hex})", KeyId.of(key.spki).toString())
    }

    @Test
    fun `OID content round-trips and malformed content has no dotted form`() {
        for (oid in listOf("1.3.6.1.4.1.99999.91.1", "2.5.29.14", "1.3.101.112", "2.999.1", "0.9")) {
            assertEquals(oid, Der.dotted(DerWriter.oidContent(oid)))
        }
        assertNull(Der.dotted(ByteArray(0)))
        assertNull(Der.dotted(byteArrayOf(0x2b, 0x81.toByte())), "ends mid-arc")
        assertNull(Der.dotted(ByteArray(11) { 0xff.toByte() } + byteArrayOf(0x01)), "an arc over 2^63")
    }

    @Test
    fun `the reference walker gives the honest key of a generated world`() {
        for (seed in 0L until 20) {
            val world = ChainGenerator.generate(seed)
            val walker = ReferenceWalker(world.anchors, world.verifier())
            assertEquals(setOf(world.honestKey), walker.walk(world.presented), "seed $seed")
            assertEquals(setOf(world.honestKey), walker.walkByName(world.presented), "seed $seed")
            assertEquals(world.anchors[world.honestAnchor].toList(), walker.path(world.presented)?.last()?.toList())
        }
    }
}
