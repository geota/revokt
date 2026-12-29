// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import com.code_intelligence.jazzer.junit.FuzzTest
import java.math.BigInteger

/**
 * Spec §9.1 target "the distrust condition's RSA length" (§4.1 "`cert.rsaBits`"): [RsaBits] answers for any input, never
 * throws, and answers the same twice. The input is then read as the modulus of a well-formed key, whose length is
 * [BigInteger]'s when that writes the number in the same bytes and it is above zero, and unknown otherwise. With
 * `JAZZER_FUZZ` unset JUnit replays `RsaBitsFuzzTestInputs/`; the nightly job runs it with `-max_len=4097`.
 */
class RsaBitsFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private val ALGORITHM = TestDer.seq(TestDer.oid("1.2.840.113549.1.1.1"), TestDer.bytes(0x05, 0x00))
        private val EXPONENT = TestDer.tlv(0x02, TestDer.bytes(1, 0, 1))

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val read = RsaBits.read(data)
            check(read == RsaBits.read(data)) { "the answer differs on a second read" }
            check(read == null || read in 1..data.size * 8) { "$read bits in ${data.size} bytes" }
            val key = TestDer.seq(TestDer.tlv(0x02, data), EXPONENT)
            val bits = RsaBits.read(TestDer.seq(ALGORITHM, TestDer.tlv(0x03, byteArrayOf(0) + key)))
            val number = data.takeIf { it.isNotEmpty() }?.let(::BigInteger)
            val expected = number?.takeIf { it.signum() > 0 && it.toByteArray().contentEquals(data) }?.bitLength()
            check(bits == expected) { "$bits, not $expected" }
        }
    }
}
