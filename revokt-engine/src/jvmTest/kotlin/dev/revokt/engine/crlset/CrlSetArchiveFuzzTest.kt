// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.engine.seed.parse.TestZip
import java.util.zip.CRC32

/**
 * Spec §9.1 target "the CRX zip and manifest" (crlset.md "The archive"): over any bytes as a CRX's archive, after a
 * header, [CrxArchive.read] either refuses them with [CrlSetMalformedException] or gives a `crl-set` and a manifest
 * version of one to four decimal components, the same on a second read. Then the input, split at its first zero byte,
 * is a `crl-set` (stored or deflated) and a manifest in an archive of production's shape: the `crl-set` reads back
 * exactly, and the manifest is read exactly when it is a JSON object with a valid `version`. With `JAZZER_FUZZ` unset
 * JUnit replays `CrlSetArchiveFuzzTestInputs/`; the nightly job runs it with `-max_len=33554433`, `MAX_CRX_BYTES` + 1.
 */
class CrlSetArchiveFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private val header = ByteArray(7) { 0x50 }
        private val version = Regex("""(0|[1-9][0-9]{0,9})(\.(0|[1-9][0-9]{0,9})){0,3}""")

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val crx = header + data
            val first = readOrNull(crx)
            if (first != null) {
                check(version.matches(first.manifestVersion)) { "version ${first.manifestVersion}" }
                check(first.manifestVersion.split('.').all { it.toLong() <= 0xFFFF_FFFFL }) { first.manifestVersion }
                val second = checkNotNull(readOrNull(crx)) { "a second read refused" }
                check(second.crlSet.contentEquals(first.crlSet) && second.manifestVersion == first.manifestVersion)
            }

            val zero = data.indexOf(0).let { if (it < 0) data.size else it }
            val crlSet = data.copyOfRange(0, zero)
            val manifest = data.copyOfRange(minOf(zero + 1, data.size), data.size)
            val zip = TestCrlSet.archive(crlSet, manifest)
            if (data.size % 2 == 1) zip.entries[0].method = TestZip.DEFLATED
            val manifestVersion =
                try {
                    CrlSetManifest.version(manifest)
                } catch (_: CrlSetMalformedException) {
                    null
                }
            val archive = zip.bytes()
            val read = readOrNull(header + archive)
            val expected = manifestVersion != null && archive.size <= CrxArchive.MAX_CRX_BYTES
            check((read != null) == expected) { "the archive read ${read != null}, the manifest $manifestVersion" }
            if (read != null) {
                check(read.crlSet.contentEquals(crlSet)) { "crl-set reads back otherwise" }
                check(read.manifestVersion == manifestVersion)
                check(CRC32().also { it.update(read.crlSet) }.value == zip.entries[0].realCrc)
            }
        }

        private fun readOrNull(crx: ByteArray): CrxContents? =
            try {
                CrxArchive.read(crx, header.size)
            } catch (_: CrlSetMalformedException) {
                null
            }
    }
}
