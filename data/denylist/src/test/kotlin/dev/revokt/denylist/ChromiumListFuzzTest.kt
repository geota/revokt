// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import com.code_intelligence.jazzer.junit.FuzzTest

/**
 * Spec §9.1 target for the denylist job's read of Chromium's `.inc` (onecrl.md §3, [Chromium.blockList]): any bytes
 * either fail the job ([DenylistJobException], the only failure it reports) or give a non-empty list of 32-byte rows.
 * With `JAZZER_FUZZ` unset JUnit replays `ChromiumListFuzzTestInputs/` in `check`. It states `-max_len=4194305`,
 * `DenylistJob.MAX_TEXT` + 1, the `.inc`'s cap; fuzz.yml does not yet discover a plain-JVM module's targets (a
 * follow-up issue).
 */
class ChromiumListFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val rows =
                try {
                    Chromium.blockList(data)
                } catch (_: DenylistJobException) {
                    return
                }
            check(
                rows.isNotEmpty() && rows.all { it.size == 32 },
            ) { "a list that is empty or has a row that is not 32 bytes" }
        }
    }
}
