// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import com.code_intelligence.jazzer.junit.FuzzTest

/**
 * Spec §9.1 target for the denylist job's read of rustls-webpki's `src/verify_cert.rs` (onecrl.md §3,
 * [Webpki.distrusted]): the input is that file, in a `.crate` that also holds `src/data/a.der`. Any bytes either fail
 * the job ([DenylistJobException]) or give a non-empty list whose every entry is that file's bytes, the only file there
 * is. With `JAZZER_FUZZ` unset JUnit replays `WebpkiListFuzzTestInputs/` in `check`. It states `-max_len=67108865`,
 * `CrateArchive.MAX_UNPACKED` + 1, the cap on the `.crate`'s unpacked bytes; fuzz.yml does not yet discover a plain-JVM
 * module's targets (a follow-up issue).
 */
class WebpkiListFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private const val ROOT = "rustls-webpki-1.0.0/src/"
        private val SPKI = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00)

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val files = mapOf(ROOT + "verify_cert.rs" to data, ROOT + "data/a.der" to SPKI)
            val list =
                try {
                    Webpki.distrusted(files, "1.0.0")
                } catch (_: DenylistJobException) {
                    return
                }
            check(
                list.isNotEmpty() &&
                    list.all {
                        it.contentEquals(SPKI)
                    },
            ) { "a list that is empty or names a file not in the crate" }
        }
    }
}
