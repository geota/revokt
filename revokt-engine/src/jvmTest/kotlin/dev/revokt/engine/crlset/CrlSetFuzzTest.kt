// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import com.code_intelligence.jazzer.junit.FuzzTest
import okio.ByteString.Companion.toByteString

/**
 * Spec §9.1 target "`crl-set`" (crlset.md "The `crl-set` file"): over any bytes, [CrlSetFile.parse] either refuses them
 * with [CrlSetMalformedException] or gives a file whose `Sequence` and `NotAfter` are in bounds and whose counts are
 * those of its records. Then the input is cut into records of a well-formed file (a parent from each 32 bytes, serials
 * from the bytes after it): the file parses, its counts match, every serial written is found under its parent unless
 * its first byte has the high bit set, and none is found under a parent not written. With `JAZZER_FUZZ` unset JUnit
 * replays `CrlSetFuzzTestInputs/`; the nightly job runs it with `-max_len=33554433`, `MAX_CRX_BYTES` + 1.
 */
class CrlSetFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val file =
                try {
                    CrlSetFile.parse(data)
                } catch (_: CrlSetMalformedException) {
                    null
                }
            if (file != null) {
                check(
                    file.sequence in 0..CrlSetFile.MAX_SEQUENCE && file.notAfterSeconds in 0..CrlSetFile.MAX_NOT_AFTER,
                )
                check(file.serialCount.toLong() <= data.size) { "${file.serialCount} serials in ${data.size} bytes" }
            }
            roundTrip(data)
        }

        /** [data] as records: 32 bytes of parent, then serials whose lengths are the next bytes, mod 21. */
        private fun roundTrip(data: ByteArray) {
            val crlSet = TestCrlSet()
            val written = LinkedHashMap<okio.ByteString, MutableList<ByteArray>>()
            var pos = 0
            while (pos + 32 <= data.size && written.size < 64) {
                val parent = data.copyOfRange(pos, pos + 32)
                pos += 32
                if (parent.toByteString() in written) continue
                val serials = ArrayList<ByteArray>()
                val count = if (pos < data.size) data[pos++].toInt() and 0x0F else 0
                repeat(count) {
                    if (pos < data.size) {
                        val length = minOf((data[pos++].toInt() and 0xFF) % 21, data.size - pos)
                        serials += data.copyOfRange(pos, pos + length)
                        pos += length
                    }
                }
                written[parent.toByteString()] = serials
                crlSet.record(parent, *serials.toTypedArray())
            }
            val file = CrlSetFile.parse(crlSet.bytes())
            check(file.parentCount == written.size) { "${file.parentCount} parents, ${written.size} written" }
            check(file.serialCount == written.values.sumOf { it.size }) { "${file.serialCount} serials" }
            for ((parent, serials) in written) {
                for (s in serials) {
                    val negative = s.isNotEmpty() && s[0] < 0
                    // A written serial with a leading zero is found only as its normalised form, which may be absent.
                    if (s.size > 1 && s[0] == 0.toByte()) continue
                    check(
                        file.isListed(parent, s) != negative,
                    ) { "serial ${s.toByteString().hex()} under ${parent.hex()}" }
                }
            }
            val absent = ByteArray(32) { 0x5A }.toByteString()
            if (absent !in written) check(written.values.flatten().none { file.isListed(absent, it) })
        }
    }
}
