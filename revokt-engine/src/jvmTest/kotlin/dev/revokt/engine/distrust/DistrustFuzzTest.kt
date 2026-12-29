// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.distrust

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.engine.denylist.DenylistFile
import okio.ByteString.Companion.toByteString
import java.nio.ByteBuffer

/**
 * Spec §9.1 target "the distrust JSON" (onecrl.md §3 "The distrust dates"): over any bytes, [DistrustFile.parse] either
 * refuses them with [DistrustMalformedException] or gives a file whose `date` is a calendar date and whose entries are
 * 32-byte hashes with a date in range. Then the input is cut into 40-byte entries, a hash and a second, and written as a
 * file of the job's shape: it parses and holds exactly those entries. With `JAZZER_FUZZ` unset JUnit replays
 * `DistrustFuzzTestInputs/`; the nightly job runs it with `-max_len=4194305`, `MAX_JSON_BYTES` + 1.
 */
class DistrustFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private const val ENTRY = 40

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val file =
                try {
                    DistrustFile.parse(data)
                } catch (_: DistrustMalformedException) {
                    null
                }
            if (file != null) {
                check(DenylistFile.calendarDateMillis(file.date) == file.dateMillis) { "date ${file.date}" }
                check(file.anchors.isNotEmpty()) { "no entry" }
                check(file.anchors.keys.all { it.size == 32 }) { "a key is not 32 bytes" }
                check(
                    file.anchors.values.all { it in 1_000..DistrustFile.MAX_SECONDS * 1_000 },
                ) { "a date out of range" }
            }
            roundTrip(data)
        }

        /** [data] as entries (at most 256), written as a file and parsed back. */
        private fun roundTrip(data: ByteArray) {
            val entries =
                (0 until minOf(data.size / ENTRY, 256))
                    .associate { n ->
                        val at = n * ENTRY
                        val second = ByteBuffer.wrap(data, at + 32, 8).getLong().mod(DistrustFile.MAX_SECONDS) + 1
                        data.toByteString(at, 32).hex() to second
                    }.toSortedMap()
            if (entries.isEmpty()) return
            val anchors =
                entries.entries.joinToString(
                    ",",
                ) { """{"spkiSha256":"${it.key}","distrustAfter":${it.value}}""" }
            val text = """{"distrustFormat":1,"date":"2026.12.28","inputs":[],"anchors":[$anchors]}"""
            val file = DistrustFile.parse(text.encodeToByteArray())
            check(file.anchors.mapKeys { it.key.hex() }.mapValues { it.value / 1_000 } == entries.toMap()) {
                "the entries read back differ"
            }
        }
    }
}
