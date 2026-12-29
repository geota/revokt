// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.KeyAlgorithm
import dev.revokt.verify.JcaAlgorithms
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.ByteArrayInputStream
import java.security.KeyPairGenerator
import java.security.NoSuchAlgorithmException
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals

/** Spec §4.1 "`KeyAlgorithm`": the reader over the keys the JDK makes, and the RSA OIDs that only the JDK takes. */
class KeyAlgorithmJdkTest {
    private fun spki(
        algorithm: String,
        curve: String? = null,
    ): ByteArray =
        KeyPairGenerator
            .getInstance(algorithm)
            .apply { if (curve != null) initialize(ECGenParameterSpec(curve)) }
            .generateKeyPair()
            .public.encoded

    @Test
    fun `key algorithm of the keys the JDK generates`() {
        assertEquals(KeyAlgorithm.RSA, KeyAlgorithmReader.read(spki("RSA")))
        assertEquals(KeyAlgorithm.RSA, KeyAlgorithmReader.read(spki("RSASSA-PSS")))
        assertEquals(KeyAlgorithm.EC_P256, KeyAlgorithmReader.read(spki("EC", "secp256r1")))
        assertEquals(KeyAlgorithm.EC_P384, KeyAlgorithmReader.read(spki("EC", "secp384r1")))
        assertEquals(KeyAlgorithm.EC_P521, KeyAlgorithmReader.read(spki("EC", "secp521r1")))
        assertEquals(KeyAlgorithm.ED25519, KeyAlgorithmReader.read(spki("Ed25519")))
        assertEquals(KeyAlgorithm.ED448, KeyAlgorithmReader.read(spki("Ed448")))
        assertEquals(KeyAlgorithm.UNKNOWN, KeyAlgorithmReader.read(spki("X25519")))
    }

    @Test
    fun `key algorithm of the brainpool and secp224r1 base points is EC_OTHER`() {
        val nist = setOf("1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35")
        for ((oid, key) in JcaAlgorithms.CURVE_PROBE_KEYS - nist) {
            assertEquals(KeyAlgorithm.EC_OTHER, KeyAlgorithmReader.read(key), oid)
        }
    }

    @Test
    fun `key algorithm of the JDK's ML-DSA keys`() {
        for (name in listOf("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) {
            val key =
                try {
                    spki(name)
                } catch (_: NoSuchAlgorithmException) {
                    null
                }
            assumeTrue(key != null, "this JDK has no ML-DSA")
            assertEquals(KeyAlgorithm.ML_DSA, KeyAlgorithmReader.read(requireNotNull(key)), name)
        }
    }

    @Test
    fun `key algorithms 2 5 8 1 1 and pkcs-1 are RSA because the JDK reads such a key as one`() {
        val rsa = VerifierInput.spkiAlgorithm(spki("RSA"))
        assertEquals(JcaAlgorithms.RSA_ENCRYPTION, rsa?.oid)
        val encoded = spki("RSA")
        // The key's BIT STRING, after the SEQUENCE header (4 bytes) and the 15-byte rsaEncryption AlgorithmIdentifier.
        val bits = encoded.copyOfRange(19, encoded.size)
        for (oid in listOf("2.5.8.1.1", "1.2.840.113549.1.1")) {
            val renamed = TestDer.seq(TestDer.seq(TestDer.oid(oid), TestDer.bytes(0x05, 0x00)), bits)
            val der = TestCert(spki = renamed).der
            val certificate = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der))
            assertEquals("RSA", certificate.publicKey.algorithm, oid)
            assertEquals(KeyAlgorithm.RSA, KeyAlgorithmReader.read(renamed), oid)
        }
    }
}
