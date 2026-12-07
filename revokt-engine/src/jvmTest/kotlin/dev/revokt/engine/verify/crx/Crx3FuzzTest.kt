// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.verify.crx

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.verify.JcaSignatureVerifier

/**
 * Spec §9.1 target "CRX3 with its protobuf header" (crlset.md "CRX3 verification"): over any bytes, [Crx3.verify] under
 * the test pins answers without throwing and never `Verified`, since no proof under the test keys can be forged. Then
 * the input rides in a CRX signed by the test keys as one unknown header field, which the signatures do not cover: that
 * CRX verifies exactly when its header holds no zip token and is at most 64 KiB. With `JAZZER_FUZZ` unset JUnit replays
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
        }
    }
}
