// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.verify.crx

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.verify.JcaSignatureVerifier

/**
 * Spec §9.1 target "CRX3 with its protobuf header" (crlset.md "CRX3 verification"): over any bytes, [Crx3.verify] under
 * the test pins answers without throwing and never `Verified`, since no proof under the test keys can be forged. Then
 * the input rides in a CRX signed by the test keys as one unknown header field, which the signatures do not cover: that
 * CRX verifies exactly when its header holds no zip token and is at most 64 KiB. Last, the input replaces one proof's
 * signature or key in that CRX (the first byte picks the proof, the length's parity which), so fuzzed bytes reach the
 * [dev.revokt.SignatureVerifier]: the CRX verifies only when they equal what they replace, and is otherwise refused
 * under `PROOF`, or `REQUIRED_KEY` when a pinned key was replaced. With `JAZZER_FUZZ` unset JUnit replays
 * `Crx3FuzzTestInputs/`; the nightly job runs it with `-max_len=33554433`, `MAX_CRX_BYTES` + 1.
 */
class Crx3FuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun verify(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private val verifier = JcaSignatureVerifier()
        private val signed: TestCrx by lazy { TestCrx() }
        private val signatures: List<ByteArray> by lazy {
            // The proofs' signatures, computed once: the header's other fields are not signed.
            val crx = signed.bytes()
            val r = ProtobufReader(crx, 12, crx.size - signed.archive.size)
            generateSequence { r.next() }
                .filter { it.number == 2L || it.number == 3L }
                .map { proof ->
                    val p = ProtobufReader(crx, proof.start, proof.end)
                    generateSequence { p.next() }.last { it.number == 2L }.let { crx.copyOfRange(it.start, it.end) }
                }.toList()
        }
        private val tokens =
            listOf(byteArrayOf(0x50, 0x4B, 5, 6), byteArrayOf(0x50, 0x4B, 6, 7), byteArrayOf(0x50, 0x4B, 6, 6))

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val raw = Crx3.verify(data, TestCrx.crlSetPin, TestCrx.publisherPin, verifier)
            check(raw is Crx3Result.Invalid) { "fuzzed bytes verified: $raw" }

            val crx =
                TestCrx().apply {
                    for ((i, s) in signatures.withIndex()) proofs[i].signature = s
                    headerAfter = Protobuf.bytesField(99, data)
                }
            val header = crx.headerBytes()
            val token =
                tokens.any { t ->
                    (0..header.size - t.size).any { i -> t.indices.all { header[i + it] == t[it] } }
                }
            val result = Crx3.verify(crx.bytes(), TestCrx.crlSetPin, TestCrx.publisherPin, verifier)
            when {
                header.size > Crx3.MAX_HEADER_BYTES -> {
                    check(result is Crx3Result.Invalid && result.clause == Crx3Clause.FRAME) { "$result" }
                }

                token -> {
                    check(result is Crx3Result.Invalid && result.clause == Crx3Clause.ZIP_TOKEN) { "$result" }
                }

                else -> {
                    check(result is Crx3Result.Verified) { "an unknown header field changed the answer: $result" }
                }
            }
            replaced(data)
        }

        /** One proof's signature or key replaced by [data]. */
        private fun replaced(data: ByteArray) {
            if (data.isEmpty()) return
            val i = (data[0].toInt() and 0xFF) % 3
            val key = data.size % 2 == 1
            val crx = TestCrx().apply { for ((j, s) in signatures.withIndex()) proofs[j].signature = s }
            val original = if (key) TestCrxKeys.spki(crx.proofs[i].key) else signatures[i]
            if (key) crx.proofs[i].publicKey = data else crx.proofs[i].signature = data
            val result = Crx3.verify(crx.bytes(), TestCrx.crlSetPin, TestCrx.publisherPin, verifier)
            if (data.contentEquals(original)) {
                check(result is Crx3Result.Verified) { "the original bytes failed: $result" }
                return
            }
            // Proofs 0 and 2 carry the pinned keys; a replaced one of the right kind leaves a pin unmet. Bytes large
            // enough to put a zip token or over 64 KiB in the header fail there first.
            val pinned = if (key && i != 1) setOf(Crx3Clause.REQUIRED_KEY) else emptySet()
            val allowed = pinned + Crx3Clause.PROOF + Crx3Clause.ZIP_TOKEN + Crx3Clause.FRAME
            check(result is Crx3Result.Invalid && result.clause in allowed) { "a fuzzed proof gave $result" }
        }
    }
}
