// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.os.Build
import android.util.Log
import dev.revokt.VerifyResult
import dev.revokt.verify.JcaSignatureVerifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec

/**
 * The verifier's curve probe on every image of the matrix, API 28 included (#588): `JcaSignatureVerifier()` over the
 * installed providers has P-256 and P-384, and verifies a P-256 and a P-384 ECDSA link the platform signed, its key the
 * SPKI a certificate carries (the curve named, the point uncompressed), and fails it with one bit flipped.
 */
class AndroidVerifierCurvesDeviceTest {
    @Test
    fun p256AndP384AreSupportedAndVerifyOnEveryImage() {
        val verifier = JcaSignatureVerifier()
        val unsupported = verifier.unsupportedOids()
        Log.i(DEVICE_TAG, "API ${Build.VERSION.SDK_INT}: the verifier's unsupported OIDs $unsupported")
        for ((curve, oid) in CURVES) {
            assertFalse("API ${Build.VERSION.SDK_INT}: $curve is unsupported", oid in unsupported)
            val pair =
                KeyPairGenerator
                    .getInstance(
                        "EC",
                    ).apply { initialize(ECGenParameterSpec(curve)) }
                    .generateKeyPair()
            val spki = namedSpki(pair.public as ECPublicKey, oid)
            val signature =
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(pair.private)
                    update(MESSAGE)
                    sign()
                }
            assertEquals(curve, VerifyResult.VERIFIED, verifier.verify(ECDSA_SHA256, spki, MESSAGE, signature))
            val flipped = MESSAGE.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            assertEquals(curve, VerifyResult.INVALID, verifier.verify(ECDSA_SHA256, spki, flipped, signature))
        }
    }

    /** Which step of the old probe (AlgorithmParameters, then a key from domain parameters) this image refuses (#588). */
    @Test
    fun recordTheOldProbeStepsOnThisImage() {
        val records = ArrayList<String>()
        for ((curve, oid) in CURVES) {
            val steps = StringBuilder("API ${Build.VERSION.SDK_INT} $curve old probe:")
            val spec =
                runCatching {
                    AlgorithmParameters
                        .getInstance("EC")
                        .apply { init(ECGenParameterSpec(oid)) }
                        .getParameterSpec(ECParameterSpec::class.java)
                }.also { steps.append(" parameters(oid) ").append(it.exceptionOrNull() ?: "ok") }
            runCatching {
                AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec(curve)) }
            }.also { steps.append("; parameters(name) ").append(it.exceptionOrNull() ?: "ok") }
            val encoded =
                spec.getOrNull()?.let { s ->
                    runCatching { KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(s.generator, s)).encoded }
                        .also {
                            steps.append("; key from parameters ").append(it.exceptionOrNull() ?: hex(it.getOrThrow()))
                        }.getOrNull()
                }
            encoded?.let { der ->
                runCatching {
                    val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
                    Signature.getInstance("SHA256withECDSA").run {
                        initVerify(key)
                        update(ByteArray(1))
                        verify(byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01))
                    }
                }.also { steps.append("; decode and (1, 1) ").append(it.exceptionOrNull() ?: it.getOrThrow()) }
            }
            Log.i(DEVICE_TAG, steps.toString())
            records += steps.toString()
        }
        // Temporary: a failing row uploads the image's results, the only place the record can be read back.
        if (Build.VERSION.SDK_INT == 28) org.junit.Assert.fail(records.joinToString("\n"))
    }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private companion object {
        val CURVES = listOf("secp256r1" to "1.2.840.10045.3.1.7", "secp384r1" to "1.3.132.0.34")

        /** `AlgorithmIdentifier { ecdsa-with-SHA256 }`, no parameters. */
        val ECDSA_SHA256 =
            byteArrayOf(0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x04, 0x03, 0x02)

        val MESSAGE = "revokt #588".encodeToByteArray()

        /** [key] as `id-ecPublicKey` on the curve [oid], its point uncompressed. */
        fun namedSpki(
            key: ECPublicKey,
            oid: String,
        ): ByteArray {
            val size = (key.params.curve.field.fieldSize + 7) / 8

            fun coordinate(v: BigInteger) =
                v.toByteArray().takeLast(size).toByteArray().let {
                    ByteArray(size - it.size) +
                        it
                }
            val point = byteArrayOf(4) + coordinate(key.w.affineX) + coordinate(key.w.affineY)
            val algorithm = der(0x30, der(0x06, oidBytes("1.2.840.10045.2.1")) + der(0x06, oidBytes(oid)))
            return der(0x30, algorithm + der(0x03, byteArrayOf(0) + point))
        }

        fun der(
            tag: Int,
            body: ByteArray,
        ): ByteArray {
            val length =
                when {
                    body.size < 0x80 -> byteArrayOf(body.size.toByte())
                    body.size < 0x100 -> byteArrayOf(0x81.toByte(), body.size.toByte())
                    else -> byteArrayOf(0x82.toByte(), (body.size shr 8).toByte(), body.size.toByte())
                }
            return byteArrayOf(tag.toByte()) + length + body
        }

        fun oidBytes(dotted: String): ByteArray {
            val arcs = dotted.split('.').map { it.toLong() }
            val out = ArrayList<Byte>()
            out += (arcs[0] * 40 + arcs[1]).toByte()
            for (arc in arcs.drop(2)) {
                val groups =
                    generateSequence(arc) {
                        (it shr 7).takeIf { v ->
                            v > 0
                        }
                    }.map { (it and 0x7F).toInt() }.toList()
                groups.indices.reversed().forEach { i -> out += (if (i > 0) groups[i] or 0x80 else groups[i]).toByte() }
            }
            return out.toByteArray()
        }
    }
}
