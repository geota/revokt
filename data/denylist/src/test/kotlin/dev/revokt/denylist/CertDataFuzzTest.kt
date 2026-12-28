// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.engine.distrust.DistrustFile

/**
 * Spec §9.1 target for the job's read of NSS's `certdata.txt` (onecrl.md §3 "The distrust dates", [Nss.roots]): any bytes
 * either fail the job ([DenylistJobException], the only failure it reports) or give a non-empty list of roots, each a
 * 64-hex key with no date or one from 2000 to 2049; read again without its comments the file gives the same roots. With
 * `JAZZER_FUZZ` unset JUnit replays `CertDataFuzzTestInputs/` in `check`. It states `-max_len=4194305`,
 * `DenylistJob.MAX_TEXT` + 1, the file's cap; fuzz.yml fuzzes it nightly in this module's `test` task (#573).
 */
class CertDataFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private val YEARS = 946_684_800L..2_524_607_999L

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val roots =
                try {
                    Nss.roots(data)
                } catch (_: DenylistJobException) {
                    return
                }
            check(roots.isNotEmpty()) { "no root" }
            check(roots.all { isLowerHex(it.spkiSha256, 64) }) { "a key that is not 64 lowercase hex" }
            check(roots.all { it.after == null || it.after in YEARS }) { "a date out of range" }
            check(YEARS.last <= DistrustFile.MAX_SECONDS)
            val bare = data.decodeToString().split('\n').filterNot { it.startsWith("#") }
            check(Nss.roots(bare.joinToString("\n").encodeToByteArray()) == roots) { "a comment changes the roots" }
        }
    }
}
