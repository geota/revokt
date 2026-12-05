// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.verify.JcaSignatureVerifier
import java.security.KeyPairGenerator

/**
 * Spec §9.1 target "`AlgorithmIdentifier`": the verifier's readers ([VerifierInput]) answer a value or null for any
 * input, never throw, and answer the same twice; and [JcaSignatureVerifier] over the JDK providers answers for any
 * input as the parameters of an `id-RSASSA-PSS` link without throwing. With `JAZZER_FUZZ` unset JUnit replays `VerifierInputFuzzTestInputs/`; the
 * nightly job runs it with `-max_len=4097`.
 */
class VerifierInputFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private val verifier = JcaSignatureVerifier()
        private val rsa =
            KeyPairGenerator
                .getInstance(
                    "RSA",
                ).apply { initialize(2048) }
                .generateKeyPair()
                .public.encoded
        private val pssOid = TestDer.oid("1.2.840.113549.1.1.10")

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val algorithm = VerifierInput.algorithm(data)
            check(same(algorithm, VerifierInput.algorithm(data))) { "algorithm differs on a second read" }
            check(
                same(VerifierInput.spkiAlgorithm(data), VerifierInput.spkiAlgorithm(data)),
            ) { "SPKI differs on a second read" }
            // As the TBS signature parameters of a PSS link: an answer, never a throw.
            verifier.verify(TestDer.seq(pssOid, data), rsa, data, data)
        }

        private fun same(
            a: AlgorithmId?,
            b: AlgorithmId?,
        ): Boolean =
            if (a == null || b == null) {
                a == b
            } else {
                a.oid == b.oid && a.parametersOid == b.parametersOid &&
                    (a.parameters ?: ByteArray(0)).contentEquals(b.parameters ?: ByteArray(0))
            }
    }
}
