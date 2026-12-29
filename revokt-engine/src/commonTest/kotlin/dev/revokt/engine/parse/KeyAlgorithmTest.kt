// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals

/** Spec §4.1 "`KeyAlgorithm`": each row of its table, by encoded key. */
class KeyAlgorithmTest {
    private val nul = TestDer.bytes(0x05, 0x00)
    private val ec = listOf("1.2.840.10045.2.1", "1.3.132.1.12", "1.3.132.1.13")
    private val nist = "2.16.840.1.101.3.4.3"

    private fun spki(
        algorithm: ByteArray,
        vararg parameters: ByteArray,
    ): ByteArray = TestDer.seq(TestDer.seq(algorithm, *parameters), TestDer.tlv(0x03, TestDer.bytes(0, 4)))

    private fun read(
        oid: String,
        vararg parameters: ByteArray,
    ): KeyAlgorithm? = KeyAlgorithmReader.read(spki(TestDer.oid(oid), *parameters))

    private fun rawOid(vararg content: Int): ByteArray = TestDer.tlv(0x06, TestDer.bytes(*content))

    private fun int(vararg content: Int): ByteArray = TestDer.tlv(0x02, TestDer.bytes(*content))

    private fun octets(vararg content: Int): ByteArray = TestDer.tlv(0x04, TestDer.bytes(*content))

    private val version = int(1)
    private val field = TestDer.seq(TestDer.oid("1.2.840.10045.1.1"), int(23))
    private val curve = TestDer.seq(octets(1), octets(2))
    private val base = octets(4, 1, 2)
    private val order = int(29)

    @Test
    fun `key algorithm of an EC key is its named curve`() {
        for (oid in ec) {
            assertEquals(KeyAlgorithm.EC_P256, read(oid, TestDer.oid("1.2.840.10045.3.1.7")), oid)
            assertEquals(KeyAlgorithm.EC_P384, read(oid, TestDer.oid("1.3.132.0.34")), oid)
            assertEquals(KeyAlgorithm.EC_P521, read(oid, TestDer.oid("1.3.132.0.35")), oid)
            // secp256k1, brainpoolP256r1, and an OID that names nothing.
            for (other in listOf("1.3.132.0.10", "1.3.36.3.3.2.8.1.1.7", "1.2.3")) {
                assertEquals(KeyAlgorithm.EC_OTHER, read(oid, TestDer.oid(other)), "$oid $other")
            }
        }
    }

    @Test
    fun `key algorithm of an EC key without a named curve is EC_UNNAMED`() {
        val seeded = TestDer.seq(octets(1), octets(2), TestDer.tlv(0x03, TestDer.bytes(0, 7)))
        for (oid in ec) {
            assertEquals(KeyAlgorithm.EC_UNNAMED, read(oid), "$oid, none")
            assertEquals(KeyAlgorithm.EC_UNNAMED, read(oid, nul), "$oid, NULL")
            for (parameters in listOf(
                TestDer.seq(version, field, curve, base, order),
                TestDer.seq(version, field, curve, base, order, int(1)),
                TestDer.seq(version, field, seeded, base, order, int(1)),
            )) {
                assertEquals(KeyAlgorithm.EC_UNNAMED, read(oid, parameters), "$oid, explicit")
            }
        }
    }

    @Test
    fun `key algorithm is unreadable for malformed EC parameters`() {
        val bad =
            mapOf(
                "an empty SEQUENCE" to TestDer.seq(),
                "no order" to TestDer.seq(version, field, curve, base),
                "a trailing element" to TestDer.seq(version, field, curve, base, order, int(1), int(1)),
                "a cofactor that is not an INTEGER" to TestDer.seq(version, field, curve, base, order, nul),
                "no version" to TestDer.seq(field, curve, base, order),
                "a field with no parameters" to
                    TestDer.seq(version, TestDer.seq(TestDer.oid("1.2.840.10045.1.1")), curve, base, order),
                "a field with two parameters" to
                    TestDer.seq(version, TestDer.seq(TestDer.oid("1.2.3"), int(1), int(1)), curve, base, order),
                "a field with a malformed OID" to
                    TestDer.seq(version, TestDer.seq(rawOid(0x2a, 0x81), int(23)), curve, base, order),
                "a curve with one coefficient" to TestDer.seq(version, field, TestDer.seq(octets(1)), base, order),
                "a curve with a trailing element" to
                    TestDer.seq(version, field, TestDer.seq(octets(1), octets(2), int(1)), base, order),
                "an OCTET STRING" to octets(1),
                "a NULL with content" to TestDer.tlv(0x05, TestDer.bytes(0)),
                "an empty OID" to rawOid(),
                "an OID that ends inside an arc" to rawOid(0x2a, 0x86),
                "P-256 with its last arc padded" to rawOid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x80, 0x07),
            )
        for (oid in ec) for ((what, parameters) in bad) assertEquals(null, read(oid, parameters), "$oid, $what")
    }

    @Test
    fun `key algorithm of every other known key`() {
        for (oid in listOf("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10", "1.2.840.113549.1.1", "2.5.8.1.1")) {
            assertEquals(KeyAlgorithm.RSA, read(oid, nul), oid)
            assertEquals(KeyAlgorithm.RSA, read(oid), oid)
            assertEquals(KeyAlgorithm.RSA, read(oid, TestDer.seq()), oid)
        }
        assertEquals(KeyAlgorithm.ED25519, read("1.3.101.112"))
        assertEquals(KeyAlgorithm.ED448, read("1.3.101.113"))
        for (i in 17..19) assertEquals(KeyAlgorithm.ML_DSA, read("$nist.$i"), "$i")
        for (i in 20..31) assertEquals(KeyAlgorithm.SLH_DSA, read("$nist.$i"), "$i")
    }

    @Test
    fun `key algorithm of any other valid OID is UNKNOWN`() {
        val unknown =
            listOf(
                "1.2.840.10040.4.1", // DSA
                "1.3.101.110", // X25519
                "1.2.840.10045.4.3.2", // a signature algorithm, ecdsa-with-SHA256
                "1.2.840.113549.1", // pkcs, above RSA's
                "1.2.840.113549.1.1.5", // a signature algorithm, sha1WithRSAEncryption
                "$nist.16",
                "$nist.32",
                "1.3.6.1.5.5.7.6.45", // a composite ML-DSA key
            )
        for (oid in unknown) assertEquals(KeyAlgorithm.UNKNOWN, read(oid), oid)
        // 2.25.<2^70>: a valid arc wider than a Long.
        val wide = rawOid(0x69, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00)
        assertEquals(KeyAlgorithm.UNKNOWN, KeyAlgorithmReader.read(spki(wide)))
        assertEquals(KeyAlgorithm.EC_OTHER, KeyAlgorithmReader.read(spki(TestDer.oid(ec[0]), wide)))
    }

    @Test
    fun `key algorithm is unreadable for a malformed key`() {
        val rsa = TestDer.oid("1.2.840.113549.1.1.1")
        val bits = TestDer.tlv(0x03, TestDer.bytes(0, 4))
        val bad =
            mapOf(
                "nothing" to ByteArray(0),
                "trailing data" to spki(rsa, nul) + TestDer.bytes(0),
                "two parameters" to spki(rsa, nul, nul),
                "no key" to TestDer.seq(TestDer.seq(rsa, nul)),
                "a key that is not a BIT STRING" to TestDer.seq(TestDer.seq(rsa, nul), octets(0)),
                "an element after the key" to TestDer.seq(TestDer.seq(rsa, nul), bits, nul),
                "no algorithm" to TestDer.seq(TestDer.seq(), bits),
                "an algorithm that is not an OID" to TestDer.seq(TestDer.seq(nul), bits),
                "an empty OID" to spki(rawOid()),
                "an OID that ends inside an arc" to spki(rawOid(0x2a, 0x81)),
                "rsaEncryption with an arc padded" to
                    spki(rawOid(0x2a, 0x86, 0x48, 0x80, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01), nul),
                "parameters that are a malformed OID" to spki(rsa, rawOid(0x80, 0x2a)),
                "a truncated key" to spki(rsa, nul).copyOf(12),
            )
        for ((what, der) in bad) assertEquals(null, KeyAlgorithmReader.read(der), what)
    }
}
