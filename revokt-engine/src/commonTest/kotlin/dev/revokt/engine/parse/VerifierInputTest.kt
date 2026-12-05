// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Spec §3 "Verifier contract" and §9.1 target "`AlgorithmIdentifier`": the verifier's readers. */
class VerifierInputTest {
    private val nul = TestDer.bytes(0x05, 0x00)

    private fun int(vararg content: Int): ByteArray = TestDer.tlv(0x02, TestDer.bytes(*content))

    private fun alg(
        oid: String,
        vararg parameters: ByteArray,
    ): ByteArray = TestDer.seq(TestDer.oid(oid), *parameters)

    @Test
    fun `verifier algorithm identifier with and without parameters`() {
        val bare = assertNotNull(VerifierInput.algorithm(alg("1.2.840.10045.4.3.2")))
        assertEquals("1.2.840.10045.4.3.2", bare.oid)
        assertNull(bare.parameters)
        assertNull(bare.parametersOid)
        assertTrue(bare.noParameters)
        val withNull = assertNotNull(VerifierInput.algorithm(alg("1.2.840.113549.1.1.11", nul)))
        assertContentEquals(nul, withNull.parameters)
        assertTrue(withNull.noParameters)
        val curve = assertNotNull(VerifierInput.algorithm(alg("1.2.840.10045.2.1", TestDer.oid("1.3.132.0.34"))))
        assertEquals("1.3.132.0.34", curve.parametersOid)
        assertEquals(false, curve.noParameters)
        // A 0x80 octet inside an arc (not leading it) is a digit: 1.2.840.113549.1.1.11 has `86 f7 0d` and `80` free.
        assertEquals("1.2.16384", assertNotNull(VerifierInput.algorithm(alg("1.2.16384"))).oid)
        val integer = assertNotNull(VerifierInput.algorithm(alg("1.2.3", int(0))))
        assertNull(integer.parametersOid)
        assertEquals(false, integer.noParameters)
        assertNull(
            VerifierInput.algorithm(alg("1.2.3", TestDer.tlv(0x06, TestDer.bytes(0x81)))),
            "an undecodable parameters OID",
        )
    }

    @Test
    fun `verifier algorithm identifier malformed`() {
        val bad =
            listOf(
                ByteArray(0),
                TestDer.bytes(0x30, 0x00),
                TestDer.seq(nul),
                TestDer.seq(TestDer.tlv(0x06)),
                TestDer.seq(TestDer.tlv(0x06, TestDer.bytes(0x2a, 0x81))),
                alg("1.2.3", nul, nul),
                alg("1.2.3") + TestDer.bytes(0x00),
                TestDer.tlv(0x31, TestDer.oid("1.2.3")),
                TestDer.bytes(0x30, 0x05, 0x06, 0x01),
                // sha256WithRSAEncryption with its 113549 arc padded: `2a 86 48 80 86 f7 0d 01 01 0b`; the JDK rejects it.
                TestDer.seq(
                    TestDer.tlv(0x06, TestDer.bytes(0x2a, 0x86, 0x48, 0x80, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b)),
                    nul,
                ),
                // A padded first arc, and P-256 with its last arc padded as the parameters OID.
                TestDer.seq(TestDer.tlv(0x06, TestDer.bytes(0x80, 0x2a, 0x03))),
                alg(
                    "1.2.840.10045.2.1",
                    TestDer.tlv(0x06, TestDer.bytes(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x80, 0x07)),
                ),
            )
        for (b in bad) {
            assertNull(
                VerifierInput.algorithm(b),
                b.joinToString(" ") { (it.toInt() and 0xff).toString(16) },
            )
        }
    }

    @Test
    fun `verifier SPKI algorithm`() {
        val key =
            TestDer.seq(
                alg("1.2.840.10045.2.1", TestDer.oid("1.2.840.10045.3.1.7")),
                TestDer.tlv(0x03, TestDer.bytes(0, 4)),
            )
        val read = assertNotNull(VerifierInput.spkiAlgorithm(key))
        assertEquals("1.2.840.10045.2.1", read.oid)
        assertEquals("1.2.840.10045.3.1.7", read.parametersOid)
        val bad =
            listOf(
                ByteArray(0),
                key + TestDer.bytes(0x00),
                TestDer.seq(alg("1.2.3")),
                TestDer.seq(alg("1.2.3"), TestDer.tlv(0x04, TestDer.bytes(0))),
                TestDer.seq(alg("1.2.3"), TestDer.tlv(0x03, TestDer.bytes(0)), nul),
                TestDer.seq(TestDer.seq(TestDer.tlv(0x06)), TestDer.tlv(0x03, TestDer.bytes(0))),
            )
        for (b in bad) assertNull(VerifierInput.spkiAlgorithm(b))
    }
}
