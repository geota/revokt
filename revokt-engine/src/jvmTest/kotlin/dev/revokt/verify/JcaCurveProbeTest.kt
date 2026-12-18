// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.verify

import dev.revokt.engine.parse.VerifierInput
import dev.revokt.verify.JcaFixtures.ECDSA_SHA256
import dev.revokt.verify.JcaFixtures.EC_KEY
import dev.revokt.verify.JcaFixtures.P256
import dev.revokt.verify.JcaFixtures.P384
import dev.revokt.verify.JcaFixtures.P521
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPublicKeySpec
import java.security.spec.InvalidKeySpecException
import java.security.spec.X509EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The curve probe's form (spec §3 "Verifier contract", #588): each table curve is probed with its base point written
 * out as the SPKI a certificate carries ([JcaAlgorithms.CURVE_PROBE_KEYS]), decoded by the provider under test alone,
 * so a provider that decodes certificate keys and runs ECDSA on a curve has that curve, whatever it builds from domain
 * parameters (API 28's `AlgorithmParameters` refuses an `ECGenParameterSpec` naming a curve by OID).
 */
class JcaCurveProbeTest {
    @Test
    fun `the probe keys are the table's curves, each an id-ecPublicKey SPKI naming its curve`() {
        assertEquals(JcaAlgorithms.CURVES, JcaAlgorithms.CURVE_PROBE_KEYS.keys)
        for ((curve, spki) in JcaAlgorithms.CURVE_PROBE_KEYS) {
            val key = VerifierInput.spkiAlgorithm(spki)
            assertEquals(EC_KEY, key?.oid, curve)
            assertEquals(curve, key?.parametersOid, curve)
        }
    }

    @Test
    fun `each probe key the JDK can make is the curve's base point as SunEC encodes it`() {
        for (curve in listOf(P256, P384, P521)) {
            val parameters = AlgorithmParameters.getInstance("EC", "SunEC").apply { init(ECGenParameterSpec(curve)) }
            val spec = parameters.getParameterSpec(ECParameterSpec::class.java)
            val encoded = KeyFactory.getInstance("EC", "SunEC").generatePublic(ECPublicKeySpec(spec.generator, spec))
            assertContentEquals(encoded.encoded, JcaAlgorithms.CURVE_PROBE_KEYS.getValue(curve), curve)
        }
    }

    @Test
    fun `a provider that decodes only X509 keys still has its curves`() {
        // A KeyFactory that builds no key from domain parameters, as API 28's did not for the old probe: verify only
        // ever decodes an X.509 SPKI, and so does the probe now.
        val x509Only =
            TestProvider("ec-x509-only")
                .signature("SHA256withECDSA") { DelegatingSignature(Signature.getInstance("SHA256withECDSA", "SunEC")) }
                .keyFactory("EC") {
                    val sunEc = KeyFactory.getInstance("EC", "SunEC")
                    DelegatingKeyFactory(sunEc) { spec ->
                        if (spec !is X509EncodedKeySpec) throw InvalidKeySpecException("X.509 only")
                        sunEc.generatePublic(spec)
                    }
                }
        val v = JcaSignatureVerifier(x509Only)
        for (curve in listOf(P256, P384, P521)) assertFalse(curve in v.unsupportedOids(), curve)
        assertFalse(ECDSA_SHA256 in v.unsupportedOids())
        assertTrue(JcaFixtures.BRAINPOOL_P256 in v.unsupportedOids(), "SunEC has no brainpool")
    }
}
