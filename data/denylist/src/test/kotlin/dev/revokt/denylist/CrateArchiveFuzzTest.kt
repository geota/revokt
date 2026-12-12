// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import com.code_intelligence.jazzer.junit.FuzzTest
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPOutputStream

/**
 * Spec §9.1 target for the denylist job's `.crate` reader (onecrl.md §3, [CrateArchive.files]): an input that starts
 * with the gzip magic is read as the `.crate`; any other is gzipped first, so the fuzzer reaches the tar reader. Any
 * bytes either fail the job ([DenylistJobException]) or give files with non-empty paths whose sizes add up to no more
 * than the unpacked cap. With `JAZZER_FUZZ` unset JUnit replays `CrateArchiveFuzzTestInputs/` in `check`. It states
 * `-max_len=16777217`, `DenylistJob.MAX_CRATE` + 1, the `.crate`'s cap; fuzz.yml does not yet discover a plain-JVM
 * module's targets (a follow-up issue).
 */
class CrateArchiveFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val gzipped = data.size >= 2 && data[0] == 0x1f.toByte() && data[1] == 0x8b.toByte()
            val crate =
                if (gzipped) {
                    data
                } else {
                    ByteArrayOutputStream()
                        .also { o ->
                            GZIPOutputStream(o).use { it.write(data) }
                        }.toByteArray()
                }
            val files =
                try {
                    CrateArchive.files(crate)
                } catch (_: DenylistJobException) {
                    return
                }
            check(files.keys.none { it.isEmpty() }) { "a file with an empty path" }
            check(files.values.sumOf { it.size.toLong() } <= CrateArchive.MAX_UNPACKED) { "more than the unpacked cap" }
        }
    }
}
