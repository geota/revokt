// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import com.code_intelligence.jazzer.junit.FuzzTest
import okio.ByteString
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString

/**
 * Spec §9.1 target "the denylist JSON" (onecrl.md §3 "Loading"): over any bytes, [DenylistFile.parse] either refuses them
 * with [DenylistMalformedException] or gives a file whose `date` is a calendar date, read back to its own millis, and
 * whose entries are 32-byte hashes. Then the input is cut into 32-byte entries, sorted and made distinct, and written
 * as a file of the job's shape: it parses, holds exactly those entries, and each hits as `contains` says. With
 * `JAZZER_FUZZ` unset JUnit replays `DenylistFuzzTestInputs/`; the nightly job runs it with `-max_len=4194305`,
 * `MAX_JSON_BYTES` + 1.
 */
class DenylistFuzzTest {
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
                    DenylistFile.parse(data)
                } catch (_: DenylistMalformedException) {
                    null
                }
            if (file != null) {
                check(DenylistFile.calendarDateMillis(file.date) == file.dateMillis) { "date ${file.date}" }
                check(file.spkiSha256.all { it.size == 32 }) { "an entry is not 32 bytes" }
                check(file.spkiSha256.size.toLong() * 66 <= data.size) { "${file.spkiSha256.size} entries" }
            }
            roundTrip(data)
        }

        /** [data] as 32-byte entries (at most 256), written as a file and parsed back. */
        private fun roundTrip(data: ByteArray) {
            val entries = sortedSetOf<String>()
            var pos = 0
            while (pos + 32 <= data.size && entries.size < 256) {
                entries += data.copyOfRange(pos, pos + 32).toByteString().hex()
                pos += 32
            }
            val text =
                """{"denylistFormat":1,"date":"2026.12.07","inputs":[],""" +
                    """"spkiSha256":${entries.joinToString(",", "[", "]") { "\"$it\"" }}}"""
            val file = DenylistFile.parse(text.encodeToByteArray())
            check(file.spkiSha256.map(ByteString::hex) == entries.toList()) { "the entries read back differ" }
            for (hex in entries) check(hex.decodeHex() in file) { "$hex is not found" }
            val absent = ByteArray(32) { 0x5A }.toByteString()
            check((absent in file) == (absent.hex() in entries))
        }
    }
}
