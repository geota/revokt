// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.verify

import dev.revokt.VerifyResult
import dev.revokt.engine.parse.VerifierInput
import dev.revokt.verify.JcaFixtures.ECDSA_SHA256
import dev.revokt.verify.JcaFixtures.EC_KEY
import dev.revokt.verify.JcaFixtures.P256
import dev.revokt.verify.JcaFixtures.P384
import dev.revokt.verify.JcaFixtures.P521
import java.security.AlgorithmParameters
import java.security.AlgorithmParametersSpi
import java.security.KeyFactory
import java.security.Security
import java.security.Signature
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPublicKeySpec
import java.security.spec.InvalidParameterSpecException
import java.security.spec.X509EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The curve probe's form (spec §3 "Verifier contract", #588): each table curve is probed with its base point written
 * out as the SPKI a certificate carries ([JcaAlgorithms.CURVE_PROBE_KEYS]), decoded by the provider under test alone,
 * which must verify a known-valid SHA256withECDSA signature under it ([JcaAlgorithms.CURVE_PROBE_SIGNATURES]) and
 * reject `(r, s) = (1, 1)`, whatever the installed providers build from domain parameters (API 28's `AlgorithmParameters` refuses an `ECGenParameterSpec` naming a curve by OID).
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
    fun `each probe signature SunEC can check is valid under its probe key, and the probe's (1, 1) is not`() {
        assertEquals(JcaAlgorithms.CURVES, JcaAlgorithms.CURVE_PROBE_SIGNATURES.keys)
        for (curve in listOf(P256, P384, P521)) {
            val key = KeyFactory.getInstance("EC", "SunEC").generatePublic(X509EncodedKeySpec(probeKey(curve)))

            fun verifies(signature: ByteArray) =
                Signature.getInstance("SHA256withECDSA", "SunEC").run {
                    initVerify(key)
                    update(JcaAlgorithms.CURVE_PROBE_MESSAGE)
                    verify(signature)
                }
            assertTrue(verifies(JcaAlgorithms.CURVE_PROBE_SIGNATURES.getValue(curve)), curve)
            assertFalse(verifies(JcaAlgorithms.ECDSA_ONE_ONE), curve)
        }
        // brainpool and P-224, which SunEC no longer has, are verified under bcprov (revokt-bc BcSignatureVerifierTest).
    }

    @Test
    fun `a provider whose ECDSA verifies nothing gets no curve`() {
        // It decodes the probe key and runs ECDSA, rejecting (1, 1) as it rejects everything: without a known-valid
        // signature verifying, the curve stays unsupported.
        val no =
            TestProvider("ecdsa-no")
                .signature("SHA256withECDSA") {
                    DelegatingSignature(Signature.getInstance("SHA256withECDSA", "SunEC")) { false }
                }.keyFactory("EC") { DelegatingKeyFactory(KeyFactory.getInstance("EC", "SunEC")) }
        val v = JcaSignatureVerifier(no)
        assertTrue(JcaAlgorithms.CURVES.all { it in v.unsupportedOids() })
        assertFalse(ECDSA_SHA256 in v.unsupportedOids())
    }

    @Test
    fun `installed providers whose EC AlgorithmParameters refuse a dotted OID still leave the curves supported`() {
        // API 28's first EC AlgorithmParameters refuses ECGenParameterSpec("1.2.840.10045.3.1.7") ("Unknown EC curve
        // name"): the old probe built its key there, the probe now never asks it.
        val trap =
            TestProvider("ec-names-only").algorithmParameters("EC") {
                NamesOnlyParameters(AlgorithmParameters.getInstance("EC", "SunEC"))
            }
        Security.insertProviderAt(trap, 1)
        try {
            assertFailsWith<InvalidParameterSpecException> {
                AlgorithmParameters.getInstance("EC").init(ECGenParameterSpec(P256))
            }
            val v = JcaSignatureVerifier()
            for (curve in listOf(P256, P384, P521)) assertFalse(curve in v.unsupportedOids(), curve)
            val ec = JcaFixtures.ec("secp256r1")
            val signed = JcaFixtures.sign("SHA256withECDSA", ec.private)
            assertEquals(
                VerifyResult.VERIFIED,
                v.verify(JcaFixtures.algId(ECDSA_SHA256), ec.public.encoded, JcaFixtures.MESSAGE, signed),
            )
        } finally {
            Security.removeProvider(trap.name)
        }
    }

    private fun probeKey(curve: String): ByteArray = JcaAlgorithms.CURVE_PROBE_KEYS.getValue(curve)

    /** SunEC's EC parameters, refusing a curve named by a dotted OID, as API 28's provider does. */
    private class NamesOnlyParameters(
        private val inner: AlgorithmParameters,
    ) : AlgorithmParametersSpi() {
        override fun engineInit(paramSpec: AlgorithmParameterSpec) {
            if (paramSpec is ECGenParameterSpec && paramSpec.name.first().isDigit()) {
                throw InvalidParameterSpecException("Unknown EC curve name: ${paramSpec.name}")
            }
            inner.init(paramSpec)
        }

        override fun engineInit(params: ByteArray) = inner.init(params)

        override fun engineInit(
            params: ByteArray,
            format: String?,
        ) = inner.init(params, format)

        override fun <T : AlgorithmParameterSpec> engineGetParameterSpec(paramSpec: Class<T>): T =
            inner.getParameterSpec(paramSpec)

        override fun engineGetEncoded(): ByteArray = inner.encoded

        override fun engineGetEncoded(format: String?): ByteArray = inner.getEncoded(format)

        override fun engineToString(): String = "NamesOnlyParameters($inner)"
    }
}
