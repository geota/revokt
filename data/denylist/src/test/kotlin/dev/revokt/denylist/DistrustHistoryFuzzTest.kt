// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.engine.distrust.DistrustFile

/**
 * Spec §9.1 target for the job's read of `distrust-history.json` (onecrl.md §3 "The distrust dates",
 * [DistrustHistory.parse]) and of git's ref advertisement ([Nss.commit]): any bytes either fail the job
 * ([DenylistJobException], the only failure it reports) or give keys of 64 lowercase hex with dates in range, and a commit
 * of 40. With `JAZZER_FUZZ` unset JUnit replays `DistrustHistoryFuzzTestInputs/` in `check`. It states
 * `-max_len=4194305`, `MAX_JSON_BYTES` + 1; fuzz.yml fuzzes it nightly in this module's `test` task (#573).
 */
class DistrustHistoryFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            try {
                val history = DistrustHistory.parse(data)
                check((history.departed.keys + history.corrections.keys).all { isLowerHex(it, 64) }) { "a bad key" }
                val dates =
                    history.departed.values + history.corrections.values.flatMap { listOfNotNull(it.after, it.answers) }
                check(dates.all { it in 1..DistrustFile.MAX_SECONDS }) { "a date out of range" }
            } catch (_: DenylistJobException) {
                // Refused.
            }
            try {
                check(isLowerHex(Nss.commit(data), 40)) { "a commit that is not 40 lowercase hex" }
            } catch (_: DenylistJobException) {
                // Refused.
            }
        }
    }
}
