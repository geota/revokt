// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.verify

import dev.revokt.VerifyResult.INVALID
import dev.revokt.VerifyResult.UNSUPPORTED
import dev.revokt.VerifyResult.VERIFIED
import dev.revokt.verify.JcaFixtures.MESSAGE
import dev.revokt.verify.JcaFixtures.NULL
import dev.revokt.verify.JcaFixtures.PSS
import dev.revokt.verify.JcaFixtures.SHA1
import dev.revokt.verify.JcaFixtures.SHA224
import dev.revokt.verify.JcaFixtures.SHA256
import dev.revokt.verify.JcaFixtures.SHA256_RSA
import dev.revokt.verify.JcaFixtures.SHA384
import dev.revokt.verify.JcaFixtures.SHA512
import dev.revokt.verify.JcaFixtures.algId
import dev.revokt.verify.JcaFixtures.exactPss
import dev.revokt.verify.JcaFixtures.flip
import dev.revokt.verify.JcaFixtures.generate
import dev.revokt.verify.JcaFixtures.jdkVerifies
import dev.revokt.verify.JcaFixtures.pssParams
import dev.revokt.verify.JcaFixtures.pssSpec
import dev.revokt.verify.JcaFixtures.rsa
import dev.revokt.verify.JcaFixtures.sign
import org.conscrypt.Conscrypt
import java.security.KeyFactory
import java.security.Provider
import java.security.Signature
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Spec §3 "`id-RSASSA-PSS`" and "From OID to JCA service" (#158): PSS runs on the provider's `RSASSA-PSS`, or else on
 * its `<hash>withRSA/PSS` for the encoding's hash, as under Conscrypt, which registers only those (Appendix A). Every
 * signature is real, made by the JDK (or by Conscrypt) with a key pair made here; a negative case flips one bit. Runs
 * under Conscrypt 2.8.0 in `jvmTest` and 2.7.0 in `jvmTestConscryptPrevious`.
 */
class JcaPssProvidersTest {
    private val rsa = rsa()
    private val hashes =
        listOf(Triple(SHA256, "SHA-256", 32), Triple(SHA384, "SHA-384", 48), Triple(SHA512, "SHA-512", 64))

    private fun jdkSignature(
        name: String,
        salt: Int,
    ): ByteArray = sign("RSASSA-PSS", rsa.private, params = pssSpec(name, name, salt))

    @Test
    fun `verifier PSS under Conscrypt verifies SHA-256, SHA-384 and SHA-512 and fails with one bit flipped`() {
        val provider = Conscrypt.newProvider()
        val v = JcaSignatureVerifier(provider)
        assertFalse(PSS in v.unsupportedOids(), "Conscrypt's SHA256/384/512withRSA/PSS make id-RSASSA-PSS supported")
        for ((hash, name, salt) in hashes) {
            val signature = jdkSignature(name, salt)
            assertEquals(VERIFIED, v.verify(exactPss(hash, salt), rsa.public.encoded, MESSAGE, signature), name)
            assertEquals(INVALID, v.verify(exactPss(hash, salt), rsa.public.encoded, MESSAGE, flip(signature)), name)
            assertEquals(INVALID, v.verify(exactPss(hash, salt), rsa.public.encoded, flip(MESSAGE), signature), name)
            // A Conscrypt-made signature under its own defaults (MGF1 on the same hash, salt of the hash length).
            val service = "${name.replace("-", "")}withRSA/PSS"
            val own =
                Signature.getInstance(service, provider).run {
                    initSign(rsa.private)
                    update(MESSAGE)
                    sign()
                }
            assertEquals(
                VERIFIED,
                v.verify(exactPss(hash, salt), rsa.public.encoded, MESSAGE, own),
                "$name, Conscrypt's",
            )
            assertEquals(INVALID, v.verify(exactPss(hash, salt), rsa.public.encoded, MESSAGE, flip(own, 0)), name)
        }
    }

    @Test
    fun `verifier PSS under Conscrypt enforces the SHA-256 encoding's salt and MGF1 hash`() {
        // Conscrypt itself checks the parameters: a real signature under the SHA-256 hash but salt 20, or MGF1 on SHA-1,
        // which the JDK verifies under its own parameters, is INVALID declared as the SHA-256 encoding (salt 32, MGF1 on
        // SHA-256).
        val v = JcaSignatureVerifier(Conscrypt.newProvider())
        for ((what, spec) in listOf(
            "salt 20" to pssSpec("SHA-256", "SHA-256", 20),
            "MGF1 on SHA-1" to pssSpec("SHA-256", "SHA-1", 32),
        )) {
            val signature = sign("RSASSA-PSS", rsa.private, params = spec)
            assertTrue(jdkVerifies("RSASSA-PSS", rsa.public, signature, params = spec), "$what: the JDK verifies it")
            assertEquals(INVALID, v.verify(exactPss(SHA256, 32), rsa.public.encoded, MESSAGE, signature), what)
        }
    }

    @Test
    fun `verifier PSS under Conscrypt keeps every other rejection INVALID`() {
        val v = JcaSignatureVerifier(Conscrypt.newProvider())
        // Each signature is valid under its declared parameters (the JDK verifies it); none is a supported encoding.
        val rejected =
            listOf(
                Triple("SHA-1, all DEFAULT", algId(PSS, pssParams()), pssSpec("SHA-1", "SHA-1", 20)),
                Triple("SHA-1 hash", algId(PSS, pssParams(SHA1, SHA256)), pssSpec("SHA-1", "SHA-256", 20)),
                Triple("MGF1 on SHA-1", exactPss(SHA256, 32, SHA1), pssSpec("SHA-256", "SHA-1", 32)),
                Triple("MGF1 on another hash", exactPss(SHA256, 32, SHA384), pssSpec("SHA-256", "SHA-384", 32)),
                Triple("SHA-224", exactPss(SHA224, 28), pssSpec("SHA-224", "SHA-224", 28)),
                Triple("salt 20", exactPss(SHA256, 20), pssSpec("SHA-256", "SHA-256", 20)),
                Triple("trailer written out", exactPss(SHA512, 64, trailer = true), pssSpec("SHA-512", "SHA-512", 64)),
            )
        for ((what, sigAlg, spec) in rejected) {
            val signature = sign("RSASSA-PSS", rsa.private, params = spec)
            assertTrue(jdkVerifies("RSASSA-PSS", rsa.public, signature, params = spec), "$what: the JDK verifies it")
            assertEquals(INVALID, v.verify(sigAlg, rsa.public.encoded, MESSAGE, signature), what)
        }
        val sha256 = jdkSignature("SHA-256", 32)
        assertEquals(INVALID, v.verify(algId(PSS), rsa.public.encoded, MESSAGE, sha256), "absent parameters")
        assertEquals(INVALID, v.verify(algId(PSS, NULL), rsa.public.encoded, MESSAGE, sha256), "NULL parameters")
        // An id-RSASSA-PSS key: outside the key table under every provider, so INVALID, not UNSUPPORTED.
        val pssKey = JcaFixtures.pair("rsa-pss") { generate("RSASSA-PSS", size = 2048) }
        val byPssKey = sign("RSASSA-PSS", pssKey.private, params = pssSpec("SHA-256", "SHA-256", 32))
        assertEquals(INVALID, v.verify(exactPss(SHA256, 32), pssKey.public.encoded, MESSAGE, byPssKey))
        // PKCS#1 still verifies beside it.
        val pkcs1 = sign("SHA256withRSA", rsa.private)
        assertEquals(VERIFIED, v.verify(algId(SHA256_RSA, NULL), rsa.public.encoded, MESSAGE, pkcs1))
    }

    @Test
    fun `verifier PSS runs on the hash-specific service for the encoding's hash when there is no RSASSA-PSS`() {
        val calls = mutableListOf<Pair<String, AlgorithmParameterSpec?>>()
        val v = JcaSignatureVerifier(pssProvider(hashSpecific = hashes.map { it.second }, calls = calls))
        assertFalse(PSS in v.unsupportedOids())
        for ((hash, name, salt) in hashes) {
            calls.clear()
            val signature = jdkSignature(name, salt)
            assertEquals(VERIFIED, v.verify(exactPss(hash, salt), rsa.public.encoded, MESSAGE, signature), name)
            val (service, spec) = calls.single()
            assertEquals("${name.replace("-", "")}withRSA/PSS", service)
            assertSpec(name, salt, spec)
            assertEquals(INVALID, v.verify(exactPss(hash, salt), rsa.public.encoded, MESSAGE, flip(signature)), name)
        }
    }

    @Test
    fun `verifier PSS prefers RSASSA-PSS when the provider has it`() {
        val calls = mutableListOf<Pair<String, AlgorithmParameterSpec?>>()
        val v =
            JcaSignatureVerifier(pssProvider(generic = true, hashSpecific = hashes.map { it.second }, calls = calls))
        for ((hash, name, salt) in hashes) {
            calls.clear()
            assertEquals(
                VERIFIED,
                v.verify(exactPss(hash, salt), rsa.public.encoded, MESSAGE, jdkSignature(name, salt)),
            )
            val (service, spec) = calls.single()
            assertEquals("RSASSA-PSS", service, name)
            assertSpec(name, salt, spec)
        }
        // RSASSA-PSS alone is enough.
        val generic = JcaSignatureVerifier(pssProvider(generic = true, calls = calls))
        assertFalse(PSS in generic.unsupportedOids())
        assertEquals(
            VERIFIED,
            generic.verify(exactPss(SHA512, 64), rsa.public.encoded, MESSAGE, jdkSignature("SHA-512", 64)),
        )
    }

    @Test
    fun `verifier PSS is unsupported without RSASSA-PSS or all three hash-specific services`() {
        for (missing in hashes.map { it.second }) {
            val calls = mutableListOf<Pair<String, AlgorithmParameterSpec?>>()
            val v = JcaSignatureVerifier(pssProvider(hashSpecific = hashes.map { it.second } - missing, calls = calls))
            assertTrue(PSS in v.unsupportedOids(), "without $missing")
            for ((hash, name, salt) in hashes) {
                assertEquals(
                    UNSUPPORTED,
                    v.verify(exactPss(hash, salt), rsa.public.encoded, MESSAGE, jdkSignature(name, salt)),
                    "without $missing: $name",
                )
            }
            assertTrue(calls.isEmpty())
        }
        val none = JcaSignatureVerifier(pssProvider(calls = mutableListOf()))
        assertTrue(PSS in none.unsupportedOids())
        // The probe decides first: an unsupported PSS is UNSUPPORTED whatever its parameters, SHA-1 included.
        assertEquals(UNSUPPORTED, none.verify(algId(PSS, pssParams()), rsa.public.encoded, MESSAGE, ByteArray(1)))
    }

    private fun assertSpec(
        name: String,
        salt: Int,
        spec: AlgorithmParameterSpec?,
    ) {
        val pss = spec as PSSParameterSpec
        assertEquals(name, pss.digestAlgorithm)
        assertEquals("MGF1", pss.mgfAlgorithm)
        assertEquals(name, (pss.mgfParameters as MGF1ParameterSpec).digestAlgorithm)
        assertEquals(salt, pss.saltLength)
        assertEquals(PSSParameterSpec.TRAILER_FIELD_BC, pss.trailerField)
    }

    /**
     * A provider with an `RSA` `KeyFactory`, `RSASSA-PSS` when [generic], and `SHA256withRSA/PSS` and its siblings for
     * the hashes in [hashSpecific]: each runs the JDK's own `RSASSA-PSS` under the parameters set on it, and records
     * the service name and those parameters in [calls].
     */
    private fun pssProvider(
        generic: Boolean = false,
        hashSpecific: List<String> = emptyList(),
        calls: MutableList<Pair<String, AlgorithmParameterSpec?>>,
    ): Provider {
        val p = TestProvider("pss-test").keyFactory("RSA") { DelegatingKeyFactory(KeyFactory.getInstance("RSA")) }
        val names =
            (if (generic) listOf("RSASSA-PSS") else emptyList()) +
                hashSpecific.map { "${it.replace("-", "")}withRSA/PSS" }
        for (name in names) p.signature(name) { RecordingPss(name, calls) }
        return p
    }

    /** The JDK's `RSASSA-PSS` behind another name, recording that name and the parameters set before `verify`. */
    private class RecordingPss(
        private val name: String,
        private val calls: MutableList<Pair<String, AlgorithmParameterSpec?>>,
        private val inner: Signature = Signature.getInstance("RSASSA-PSS"),
    ) : DelegatingSignature(inner) {
        private var spec: AlgorithmParameterSpec? = null

        override fun engineSetParameter(params: AlgorithmParameterSpec?) {
            spec = params
            inner.setParameter(params)
        }

        override fun engineVerify(sigBytes: ByteArray): Boolean {
            calls += name to spec
            return super.engineVerify(sigBytes)
        }
    }
}
