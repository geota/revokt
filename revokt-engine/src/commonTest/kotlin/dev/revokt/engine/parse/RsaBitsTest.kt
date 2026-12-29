// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals

/** Spec §4.1 "`cert.rsaBits`": the length of an RSA key, and which keys have none that can be read. */
class RsaBitsTest {
    private val nul = TestDer.bytes(0x05, 0x00)
    private val exponent = TestDer.tlv(0x02, TestDer.bytes(1, 0, 1))
    private val rsa = TestDer.oid("1.2.840.113549.1.1.1")
    private val oids = listOf("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10", "1.2.840.113549.1.1", "2.5.8.1.1")

    /** A modulus of [bits] significant bits as DER writes it, with a `00` ahead of a set top bit. */
    private fun modulus(bits: Int): ByteArray {
        val bytes = ByteArray((bits + 7) / 8) { 0x55 }
        bytes[0] = (1 shl (bits - 1) % 8).toByte()
        return if (bytes[0] < 0) byteArrayOf(0) + bytes else bytes
    }

    private fun integer(content: ByteArray): ByteArray = TestDer.tlv(0x02, content)

    private fun key(modulus: ByteArray): ByteArray = TestDer.seq(integer(modulus), exponent)

    private fun spki(
        key: ByteArray,
        algorithm: ByteArray = TestDer.seq(rsa, nul),
        unused: Int = 0,
    ): ByteArray = TestDer.seq(algorithm, TestDer.tlv(0x03, byteArrayOf(unused.toByte()) + key))

    @Test
    fun `rsa bits are the modulus's significant bits under each identifier`() {
        for (oid in oids) {
            for (bits in listOf(1, 7, 8, 9, 1_024, 2_047, 2_048, 2_049, 4_096, 16_384)) {
                for (parameters in listOf(nul, ByteArray(0))) {
                    val der = spki(key(modulus(bits)), TestDer.seq(TestDer.oid(oid), parameters))
                    assertEquals(KeyAlgorithm.RSA, KeyAlgorithmReader.read(der), oid)
                    assertEquals(bits, RsaBits.read(der), "$oid, $bits")
                }
            }
        }
    }

    @Test
    fun `rsa bits are unknown when the exponent is no INTEGER of DER, whatever its value otherwise`() {
        for (oid in oids) {
            fun read(vararg exponent: Int): Int? {
                val key = TestDer.seq(integer(modulus(2_048)), integer(TestDer.bytes(*exponent)))
                return RsaBits.read(spki(key, TestDer.seq(TestDer.oid(oid), nul)))
            }
            assertEquals(null, read(), "$oid, empty")
            assertEquals(null, read(0, 3), "$oid, a needless 00")
            assertEquals(null, read(0xff, 0x80), "$oid, a needless ff")
            for (e in listOf(intArrayOf(3), intArrayOf(0), intArrayOf(0x80), intArrayOf(0, 0x80))) {
                assertEquals(2_048, read(*e), "$oid, ${e.toList()}")
            }
        }
    }

    @Test
    fun `rsa bits of a malformed key are unknown`() {
        val good = modulus(2_048)
        val bad =
            mapOf(
                "nothing" to ByteArray(0),
                "trailing data" to spki(key(good)) + 0,
                "an element after the key" to
                    TestDer.seq(TestDer.seq(rsa, nul), TestDer.tlv(0x03, byteArrayOf(0) + key(good)), nul),
                "no key" to TestDer.seq(TestDer.seq(rsa, nul)),
                "an empty BIT STRING" to TestDer.seq(TestDer.seq(rsa, nul), TestDer.tlv(0x03)),
                "unused bits" to spki(key(good), unused = 1),
                "no RSAPublicKey" to spki(ByteArray(0)),
                "an element after the RSAPublicKey" to spki(key(good) + nul),
                "no exponent" to spki(TestDer.seq(integer(good))),
                "a third number" to spki(TestDer.seq(integer(good), exponent, exponent)),
                "a modulus that is not an INTEGER" to spki(TestDer.seq(TestDer.tlv(0x04, good), exponent)),
                "an exponent that is not an INTEGER" to spki(TestDer.seq(integer(good), nul)),
                "an empty modulus" to spki(key(ByteArray(0))),
                "a modulus of zero" to spki(key(byteArrayOf(0))),
                "a negative modulus" to spki(key(good.drop(1).toByteArray())),
                "a padded modulus" to spki(key(byteArrayOf(0) + good)),
                "a padded positive modulus" to spki(key(byteArrayOf(0) + modulus(2_047))),
                "a length in more octets than it needs" to
                    spki(TestDer.bytes(0x30, 0x81, 0x06) + integer(TestDer.bytes(5)) + integer(TestDer.bytes(3))),
                "a truncated key" to spki(key(good)).copyOf(200),
            )
        for ((what, der) in bad) assertEquals(null, RsaBits.read(der), what)
        val small = TestDer.bytes(0x30, 0x06) + integer(TestDer.bytes(5)) + integer(TestDer.bytes(3))
        assertEquals(3, RsaBits.read(spki(small)))
    }
}
