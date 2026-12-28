// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.engine.parse.AlgorithmId
import dev.revokt.engine.parse.SignedBytes
import dev.revokt.engine.parse.VerifierInput
import dev.revokt.engine.verify.RsaPss
import okio.ByteString
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString

/**
 * Whether a verifier's `INVALID` says that another key made a signature (onecrl.md §4 "With no path"). A verifier also
 * answers `INVALID` for what it refuses to evaluate (spec §3 "Verifier contract"), and the platform verifies some of
 * that: SHA-1, a PSS salt of another length, an ECDSA INTEGER with a wrong sign. So `INVALID` counts only for what every
 * verifier evaluates: RSA PKCS#1 v1.5 and ECDSA with SHA-256, SHA-384 or SHA-512 and no parameters, and [RsaPss]'s three
 * encodings, under an `rsaEncryption` key or one on P-256, P-384 or P-521, an ECDSA value being strict DER and in range.
 * A gap here costs a verification's certainty, never a hit.
 */
internal object Evaluable {
    private const val PKCS1 = "1.2.840.113549.1.1"

    private val RSA = (11..13).map { "$PKCS1.$it" }.toSet()
    private val ECDSA = (2..4).map { "1.2.840.10045.4.3.$it" }.toSet()

    /** Each curve's order n (SEC 2), big-endian without leading zeros. */
    private val ORDERS: Map<String, ByteString> =
        mapOf(
            "1.2.840.10045.3.1.7" to "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            "1.3.132.0.34" to
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            "1.3.132.0.35" to
                "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa" +
                "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
        ).mapValues { it.value.decodeHex() }

    /** Whether every verifier evaluates [child]'s signature under the `SubjectPublicKeyInfo` [spki]. */
    fun evaluates(
        child: SignedBytes,
        spki: ByteArray,
    ): Boolean {
        val algorithm = VerifierInput.algorithm(child.algorithm) ?: return false
        val key = VerifierInput.spkiAlgorithm(spki) ?: return false
        return when (key.oid) {
            "$PKCS1.1" -> key.noParameters && rsa(algorithm, child)
            "1.2.840.10045.2.1" -> algorithm.oid in ECDSA && algorithm.noParameters && inRange(key, child.signature)
            else -> false
        }
    }

    private fun rsa(
        algorithm: AlgorithmId,
        child: SignedBytes,
    ): Boolean = (algorithm.oid in RSA && algorithm.noParameters) || child.algorithm.toByteString() in RsaPss.ENCODINGS

    /** Whether [signature] is a strict DER `Ecdsa-Sig-Value` with r and s in 1 to n − 1 (spec §3 "ECDSA range check"). */
    private fun inRange(
        key: AlgorithmId,
        signature: ByteArray,
    ): Boolean {
        val order = ORDERS[key.parametersOid] ?: return false
        val (r, s) = VerifierInput.ecdsaSignature(signature) ?: return false
        return inRange(r, order) && inRange(s, order)
    }

    private fun inRange(
        integer: ByteArray,
        order: ByteString,
    ): Boolean {
        val bytes = integer.toByteString()
        val magnitude = if (bytes[0] == 0.toByte()) bytes.substring(1) else bytes
        // Without leading zeros the longer is the larger; zero's magnitude is empty. ByteString compares unsigned.
        return magnitude.size in 1..order.size && (magnitude.size < order.size || magnitude < order)
    }
}
