// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import dev.revokt.VerifyResult
import dev.revokt.verify.JcaSignatureVerifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Provider
import java.security.Security
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

/**
 * `AndroidPssVerifierDeviceTest` of test-plan.md "Verifier" [emulator] (spec §3 "`id-RSASSA-PSS`", #158): on every image
 * of the matrix, `JcaSignatureVerifier` over the platform Conscrypt (`AndroidOpenSSL`) alone and over the installed
 * providers verifies a PSS signature with SHA-256, SHA-384 and SHA-512 through the platform's `<hash>withRSA/PSS`, and
 * fails it with one bit flipped; `id-RSASSA-PSS` is not in `unsupportedOids()`, and a SHA-1 PSS signature is `INVALID`.
 * The key pair is made here and every signature is the platform's own.
 */
class AndroidPssVerifierDeviceTest {
    private val platform: Provider = checkNotNull(Security.getProvider("AndroidOpenSSL")) { "no AndroidOpenSSL" }
    private val rsa = KeyPairGenerator.getInstance("RSA", platform).apply { initialize(KEY_BITS) }.generateKeyPair()

    @Test
    fun pssVerifiesUnderThePlatformConscryptAndFailsWithOneBitFlipped() {
        for (verifier in listOf(JcaSignatureVerifier(platform), JcaSignatureVerifier())) {
            assertFalse(PSS_OID in verifier.unsupportedOids())
            for ((name, salt, sigAlg) in ENCODINGS) {
                val signature = sign("${name.replace("-", "")}withRSA/PSS", spec(name, name, salt))
                assertEquals(
                    name,
                    VerifyResult.VERIFIED,
                    verifier.verify(hex(sigAlg), rsa.public.encoded, MESSAGE, signature),
                )
                val flipped = signature.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
                assertEquals(
                    name,
                    VerifyResult.INVALID,
                    verifier.verify(hex(sigAlg), rsa.public.encoded, MESSAGE, flipped),
                )
            }
            // SHA-1 PSS, all DEFAULT (`30 0d 06 09 <id-RSASSA-PSS> 30 00`): INVALID, as before #158 over the JDK.
            val sha1 = sign("SHA1withRSA/PSS", spec("SHA-1", "SHA-1", SHA1_SALT))
            assertEquals(VerifyResult.INVALID, verifier.verify(hex(SHA1_DEFAULTS), rsa.public.encoded, MESSAGE, sha1))
        }
    }

    private fun sign(
        service: String,
        spec: PSSParameterSpec,
    ): ByteArray =
        Signature.getInstance(service, platform).run {
            initSign(rsa.private)
            setParameter(spec)
            update(MESSAGE)
            sign()
        }

    private fun spec(
        hash: String,
        mgfHash: String,
        salt: Int,
    ) = PSSParameterSpec(hash, "MGF1", MGF1ParameterSpec(mgfHash), salt, PSSParameterSpec.TRAILER_FIELD_BC)

    private fun hex(s: String): ByteArray =
        ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private companion object {
        const val KEY_BITS = 2048
        const val SHA1_SALT = 20
        const val PSS_OID = "1.2.840.113549.1.1.10"
        val MESSAGE = "revokt PSS device test".encodeToByteArray()

        /** rustls-pki-types' `alg_id::RSA_PSS_SHA256/384/512` under their SEQUENCE header, as mozilla::pkix matches them. */
        val ENCODINGS: List<Triple<String, Int, String>> =
            listOf(Triple("SHA-256", 32, 1), Triple("SHA-384", 48, 2), Triple("SHA-512", 64, 3)).map {
                val (name, salt, arc) = it
                val hash = "300d060960864801650304020${arc}0500"
                val mgf1 = "a11c301a06092a864886f70d010108$hash"
                Triple(name, salt, "304106092a864886f70d01010a3034a00f$hash${mgf1}a2030201${"%02x".format(salt)}")
            }

        const val SHA1_DEFAULTS = "300d06092a864886f70d01010a3000"
    }
}
