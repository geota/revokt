// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.KeyAlgorithm

/**
 * Spec §9.1 target "the distrust condition's key reader" (§4.1 "`KeyAlgorithm`"): [KeyAlgorithmReader] answers for any
 * input, never throws, and answers the same twice. Where [VerifierInput], the verifier's own reader, names the key's
 * algorithm and curve, the two agree. The input is then read as the parameters of an EC key, which name a curve only when
 * they are exactly its OID. With `JAZZER_FUZZ` unset JUnit replays `KeyAlgorithmFuzzTestInputs/`; the nightly job runs it
 * with `-max_len=4097`.
 */
class KeyAlgorithmFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private const val EC = "1.2.840.10045.2.1"
        private val CURVES =
            mapOf(
                "1.2.840.10045.3.1.7" to KeyAlgorithm.EC_P256,
                "1.3.132.0.34" to KeyAlgorithm.EC_P384,
                "1.3.132.0.35" to KeyAlgorithm.EC_P521,
            )
        private val KEY = TestDer.tlv(0x03, TestDer.bytes(0, 4))

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val read = KeyAlgorithmReader.read(data)
            check(read == KeyAlgorithmReader.read(data)) { "the answer differs on a second read" }
            agrees(data, read)
            val asParameters = TestDer.seq(TestDer.seq(TestDer.oid(EC), data), KEY)
            agrees(asParameters, KeyAlgorithmReader.read(asParameters))
        }

        private fun agrees(
            spki: ByteArray,
            read: KeyAlgorithm?,
        ) {
            val key = VerifierInput.spkiAlgorithm(spki)
            if (key == null || key.oid != EC) {
                if (key != null) check(read != null || key.parameters != null) { "a readable ${key.oid} has no name" }
                return
            }
            val curve = CURVES[key.parametersOid]
            when {
                curve != null -> check(read == curve) { "$read, not $curve" }
                key.parametersOid != null -> check(read == KeyAlgorithm.EC_OTHER) { "$read, not EC_OTHER" }
                else -> check(read == null || read == KeyAlgorithm.EC_UNNAMED) { "$read without a named curve" }
            }
        }
    }
}
