// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.engine.parse.SignedBytes
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.verify.RsaPss
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** onecrl.md §4 "With no path": the signatures whose `INVALID` says that another key made them. */
class EvaluableTest {
    private val nul = TestDer.tlv(0x05)
    private val pkcs1 = "1.2.840.113549.1.1"
    private val ecdsa = "1.2.840.10045.4.3"
    private val p256 = "1.2.840.10045.3.1.7"
    private val rsaKey = spki("$pkcs1.1", nul)
    private val ecKey = spki("1.2.840.10045.2.1", TestDer.oid(p256))
    private val oneOne = value(BigInteger.ONE, BigInteger.ONE)

    private fun spki(
        oid: String,
        vararg parameters: ByteArray,
    ) = TestDer.seq(TestDer.seq(TestDer.oid(oid), *parameters), TestDer.tlv(0x03, TestDer.bytes(0, 1)))

    private fun integer(v: BigInteger) = TestDer.tlv(0x02, v.toByteArray())

    private fun value(
        r: BigInteger,
        s: BigInteger,
    ) = TestDer.seq(integer(r), integer(s))

    private fun evaluates(
        spki: ByteArray,
        algorithm: ByteArray,
        signature: ByteArray = oneOne,
    ) = Evaluable.evaluates(SignedBytes(algorithm, ByteArray(0), signature), spki)

    private fun algorithm(
        oid: String,
        vararg parameters: ByteArray,
    ) = TestDer.seq(TestDer.oid(oid), *parameters)

    @Test
    fun `RSA PKCS1 and ECDSA with SHA-256, SHA-384 and SHA-512 are evaluated, each under its own key`() {
        for (i in 1..16) {
            assertEquals(i in 11..13, evaluates(rsaKey, algorithm("$pkcs1.$i", nul)), "$pkcs1.$i")
            assertEquals(i in 11..13, evaluates(rsaKey, algorithm("$pkcs1.$i")), "$pkcs1.$i, absent")
        }
        for (i in 1..4) assertEquals(i >= 2, evaluates(ecKey, algorithm("$ecdsa.$i")), "$ecdsa.$i")
        assertFalse(evaluates(ecKey, algorithm("1.2.840.10045.4.1")), "SHA-1")
        assertFalse(evaluates(ecKey, algorithm("$pkcs1.11")))
        assertFalse(evaluates(rsaKey, algorithm("$ecdsa.2")))
        assertFalse(evaluates(spki("1.3.101.112"), algorithm("1.3.101.112")), "Ed25519")
        // Parameters where none belong.
        assertFalse(evaluates(rsaKey, algorithm("$pkcs1.11", TestDer.seq())))
        assertFalse(evaluates(ecKey, algorithm("$ecdsa.2", TestDer.seq())))
    }

    @Test
    fun `PSS is evaluated in its three encodings under an rsaEncryption key alone`() {
        for (encoding in RsaPss.ENCODINGS.keys) {
            assertTrue(evaluates(rsaKey, encoding.toByteArray()))
            assertFalse(evaluates(spki("$pkcs1.10"), encoding.toByteArray()))
            assertFalse(evaluates(ecKey, encoding.toByteArray()))
            // The salt length is the last octet.
            val salted = encoding.toByteArray().also { it[it.size - 1] = 20 }
            assertFalse(evaluates(rsaKey, salted))
        }
    }

    @Test
    fun `an unreadable algorithm or key, or a key with other parameters, is not evaluated`() {
        assertFalse(evaluates(rsaKey, nul))
        assertFalse(evaluates(nul, algorithm("$pkcs1.11")))
        assertFalse(evaluates(spki("$pkcs1.1", TestDer.seq()), algorithm("$pkcs1.11")))
        assertFalse(evaluates(spki("1.2.840.10045.2.1"), algorithm("$ecdsa.2")), "no curve")
        assertFalse(evaluates(spki("1.2.840.10045.2.1", TestDer.oid("1.3.132.0.10")), algorithm("$ecdsa.2")))
    }

    @Test
    fun `an ECDSA value is evaluated from 1 to n - 1, in strict DER, on each curve`() {
        val one = BigInteger.ONE
        for ((curve, oid) in mapOf("secp256r1" to p256, "secp384r1" to "1.3.132.0.34", "secp521r1" to "1.3.132.0.35")) {
            val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }
            val public = generator.generateKeyPair().public as ECPublicKey
            val named = AlgorithmParameters.getInstance("EC").apply { init(public.params) }.encoded
            assertTrue(TestDer.oid(oid).contentEquals(named), curve)
            val n = public.params.order

            fun at(
                r: BigInteger,
                s: BigInteger = one,
            ) = evaluates(public.encoded, algorithm("$ecdsa.2"), value(r, s))
            for (v in listOf(one, n - one, BigInteger.valueOf(128))) assertTrue(at(v) && at(one, v), "$curve $v")
            for (v in listOf(BigInteger.ZERO, -one, n, n + one, n.shiftLeft(8))) {
                assertFalse(at(v), "$curve r $v")
                assertFalse(at(one, v), "$curve s $v")
            }
        }
        val i = integer(one)
        val padded = TestDer.tlv(0x02, TestDer.bytes(0, 1))
        val longLength = TestDer.bytes(0x02, 0x81, 1, 1)
        for (signature in listOf(
            ByteArray(0),
            nul,
            TestDer.seq(i),
            TestDer.seq(i, i, i),
            TestDer.seq(i, padded),
            TestDer.seq(i, longLength),
            TestDer.seq(i, TestDer.tlv(0x02)),
            TestDer.seq(i, i) + nul,
        )) {
            assertFalse(evaluates(ecKey, algorithm("$ecdsa.2"), signature), signature.toList().toString())
        }
    }
}
