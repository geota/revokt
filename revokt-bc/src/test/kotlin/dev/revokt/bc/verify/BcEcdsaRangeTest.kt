// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.bc.verify

import dev.revokt.VerifyResult
import dev.revokt.VerifyResult.INVALID
import dev.revokt.VerifyResult.VERIFIED
import dev.revokt.bc.verify.BcFixtures.MESSAGE
import dev.revokt.bc.verify.BcFixtures.algId
import dev.revokt.bc.verify.BcFixtures.bytes
import dev.revokt.bc.verify.BcFixtures.ecdsa
import dev.revokt.bc.verify.BcFixtures.integer
import dev.revokt.bc.verify.BcFixtures.seq
import dev.revokt.bc.verify.BcFixtures.sign
import dev.revokt.bc.verify.BcFixtures.tlv
import dev.revokt.verify.JcaSignatureVerifier
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.junit.jupiter.api.Timeout
import java.math.BigInteger
import java.math.BigInteger.ONE
import java.math.BigInteger.ZERO
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Spec §3 "ECDSA range check" under BouncyCastle, with the brainpool cases test-plan §9 gives to `revokt-bc`: n is the
 * order of the decoded key's own curve (`ECPublicKey.params.order`, here a BouncyCastle key), and an `r` or `s`
 * outside `[1, n − 1]`, or an `ECDSA-Sig-Value` outside the DER profile, is `INVALID` before a `Signature` is created.
 *
 * Two verifiers run every row: [BcSignatureVerifier] itself, and `JcaSignatureVerifier` over [CountingBcProvider],
 * whose services are BouncyCastle's own, counting the `Signature` instances it makes, so "before `Signature`" is seen
 * rather than inferred (BouncyCastle's `ECDSASigner` range-checks too, so its answer alone could not show whose check
 * decided).
 */
@Timeout(60)
class BcEcdsaRangeTest {
    private val ecdsaNames = listOf("SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA")
    private val counting = CountingBcProvider(ecdsaNames, listOf("EC"))
    private val countingVerifier = JcaSignatureVerifier(counting)
    private val verifier = BcSignatureVerifier()

    /** Each curve with the ECDSA OID and JCA name it signs under: the brainpool curves, and the NIST ones for contrast. */
    private val curves =
        listOf(
            Triple("brainpoolP256r1", BcFixtures.ECDSA_SHA256, "SHA256withECDSA"),
            Triple("brainpoolP384r1", BcFixtures.ECDSA_SHA384, "SHA384withECDSA"),
            Triple("brainpoolP512r1", BcFixtures.ECDSA_SHA512, "SHA512withECDSA"),
            Triple("secp256r1", BcFixtures.ECDSA_SHA256, "SHA256withECDSA"),
            Triple("secp384r1", BcFixtures.ECDSA_SHA384, "SHA384withECDSA"),
            Triple("secp521r1", BcFixtures.ECDSA_SHA512, "SHA512withECDSA"),
        )

    private fun order(pair: KeyPair): BigInteger = (pair.public as ECPublicKey).params.order

    /** [signature] under [pair] and [oid] by [BcSignatureVerifier], and by the counting one with whether it made a `Signature`. */
    private fun verify(
        oid: String,
        pair: KeyPair,
        signature: ByteArray,
        message: ByteArray = MESSAGE,
    ): Pair<VerifyResult, Pair<VerifyResult, Boolean>> {
        val plain = verifier.verify(algId(oid), pair.public.encoded, message, signature)
        val before = counting.signaturesMade
        val counted = countingVerifier.verify(algId(oid), pair.public.encoded, message, signature)
        return plain to (counted to (counting.signaturesMade > before))
    }

    private fun rejectedEarly(): Pair<VerifyResult, Pair<VerifyResult, Boolean>> = INVALID to (INVALID to false)

    @Test
    fun `verifier the brainpool orders are RFC 5639's n`() {
        val n =
            mapOf(
                "brainpoolP256r1" to "A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7",
                "brainpoolP384r1" to
                    "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565",
                "brainpoolP512r1" to
                    "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069",
            )
        for ((curve, hex) in n) assertEquals(BigInteger(hex, 16), order(BcFixtures.ec(curve)), curve)
        // Every curve here is supported under BouncyCastle, so the range check, not the probe, decides each row.
        val curveOids =
            setOf(BcFixtures.BRAINPOOL_P256, BcFixtures.BRAINPOOL_P384, BcFixtures.BRAINPOOL_P512, BcFixtures.P256)
        assertTrue(verifier.unsupportedOids().intersect(curveOids).isEmpty())
        assertTrue(countingVerifier.unsupportedOids().intersect(curveOids).isEmpty())
    }

    @Test
    fun `verifier an ECDSA r or s outside 1 to n-1 is INVALID before the Signature under BouncyCastle`() {
        for ((curve, oid, _) in curves) {
            val pair = BcFixtures.ec(curve)
            val n = order(pair)
            val cases =
                listOf(
                    "r = 0" to ecdsa(ZERO, ONE),
                    "s = 0" to ecdsa(ONE, ZERO),
                    "r = s = 0 (CVE-2022-21449)" to ecdsa(ZERO, ZERO),
                    "r = n" to ecdsa(n, ONE),
                    "s = n" to ecdsa(ONE, n),
                    "r = n + 1" to ecdsa(n + ONE, ONE),
                    "s = n + 1" to ecdsa(ONE, n + ONE),
                    "r = -1" to ecdsa(ONE.negate(), ONE),
                    "s = -(n - 1)" to ecdsa(ONE, (n - ONE).negate()),
                )
            for ((what, sig) in cases) assertEquals(rejectedEarly(), verify(oid, pair, sig), "$curve $what")
        }
    }

    @Test
    fun `verifier a genuine brainpool signature's r or s moved out of range is INVALID before the Signature`() {
        for ((curve, oid, name) in curves) {
            val pair = BcFixtures.ec(curve)
            val n = order(pair)
            val (r, s) = rs(sign(name, pair.private))
            // r + n and s + n reduce to the genuine values mod n: a verifier that reduced first would accept them.
            for ((what, sig) in listOf(
                "r + n" to ecdsa(r + n, s),
                "s + n" to ecdsa(r, s + n),
                "r = s = n" to ecdsa(n, n),
            )) {
                assertEquals(rejectedEarly(), verify(oid, pair, sig), "$curve $what")
            }
        }
    }

    @Test
    fun `verifier a malformed ECDSA-Sig-Value is INVALID before the Signature under BouncyCastle`() {
        for ((curve, oid, name) in curves.take(3)) {
            val pair = BcFixtures.ec(curve)
            val genuine = sign(name, pair.private)
            val one = integer(ONE)
            val cases =
                listOf(
                    "empty" to ByteArray(0),
                    "raw r || s" to ByteArray(64) { 1 },
                    "s missing" to seq(one),
                    "three INTEGERs" to seq(one, one, one),
                    "a byte after a genuine signature" to genuine + bytes(0x00),
                    "a SET" to tlv(0x31, one, one),
                    "r with a redundant leading 00" to seq(tlv(0x02, bytes(0x00, 0x01)), one),
                    "r = 0x80 without its 00 (negative)" to seq(tlv(0x02, bytes(0x80)), one),
                    "a non-minimal INTEGER length" to seq(concatHeader(0x02, bytes(0x81, 0x01), bytes(1)), one),
                    "an indefinite length" to bytes(0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00),
                    "a truncated genuine signature" to genuine.copyOf(genuine.size - 1),
                )
            for ((what, sig) in cases) assertEquals(rejectedEarly(), verify(oid, pair, sig), "$curve $what")
        }
    }

    @Test
    fun `verifier an in-range r and s reach BouncyCastle's Signature`() {
        for ((curve, oid, _) in curves) {
            val pair = BcFixtures.ec(curve)
            val n = order(pair)
            // Each bound is in range, so BouncyCastle decides, and no such signature is of MESSAGE.
            for ((r, s) in listOf(ONE to n - ONE, n - ONE to ONE, ONE to ONE, n - ONE to n - ONE)) {
                assertEquals(INVALID to (INVALID to true), verify(oid, pair, ecdsa(r, s)), "$curve r = $r, s = $s")
            }
        }
    }

    @Test
    fun `verifier genuine BouncyCastle ECDSA signatures verify, high s included`() {
        for ((curve, oid, name) in curves) {
            val pair = BcFixtures.ec(curve)
            val n = order(pair)
            val genuine = sign(name, pair.private)
            assertEquals(VERIFIED to (VERIFIED to true), verify(oid, pair, genuine), curve)
            // test-plan §9: the signature rewritten to (r, n − s); n is odd, so one of the two s values is high.
            val (r, s) = rs(genuine)
            assertEquals(VERIFIED to (VERIFIED to true), verify(oid, pair, ecdsa(r, n - s)), "$curve (r, n - s)")
            assertEquals(
                INVALID to (INVALID to true),
                verify(oid, pair, genuine, message = BcFixtures.flip(MESSAGE)),
                curve,
            )
        }
    }

    @Test
    fun `verifier a brainpool key on another curve's signature is INVALID`() {
        // A brainpoolP256r1 signature checked under a brainpoolP384r1 key: in range for the larger n, wrong key.
        val small = BcFixtures.ec("brainpoolP256r1")
        val large = BcFixtures.ec("brainpoolP384r1")
        val signature = sign("SHA256withECDSA", small.private)
        assertEquals(INVALID to (INVALID to true), verify(BcFixtures.ECDSA_SHA256, large, signature))
        assertEquals(VERIFIED to (VERIFIED to true), verify(BcFixtures.ECDSA_SHA256, small, signature))
        // The other way round: the larger curve's r or s may exceed the smaller n, and is then rejected early.
        val big = sign("SHA256withECDSA", large.private)
        val (r, s) = rs(big)
        val n = order(small)
        val expected = if (r < n && s < n) INVALID to (INVALID to true) else rejectedEarly()
        assertEquals(expected, verify(BcFixtures.ECDSA_SHA256, small, big))
    }

    /** The `(r, s)` of a DER `ECDSA-Sig-Value`, read through BouncyCastle's ASN.1 parser. */
    private fun rs(signature: ByteArray): Pair<BigInteger, BigInteger> {
        val sequence = ASN1Sequence.getInstance(signature)
        return ASN1Integer.getInstance(sequence.getObjectAt(0)).value to
            ASN1Integer.getInstance(sequence.getObjectAt(1)).value
    }

    private fun concatHeader(
        tag: Int,
        length: ByteArray,
        content: ByteArray,
    ): ByteArray = BcFixtures.concat(bytes(tag), length, content)
}
