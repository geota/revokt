// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.RevoktLimits
import dev.revokt.engine.zip.ZipArchive
import dev.revokt.engine.zip.ZipEntry
import dev.revokt.engine.zip.ZipFormatException
import dev.revokt.engine.zip.ZipLimits
import dev.revokt.engine.zip.printable
import okio.source
import java.io.ByteArrayInputStream
import java.io.EOFException

/** The two entries the CRLSet reads from a verified CRX's archive: `manifest.json`'s `version` and the `crl-set` bytes. */
internal class CrxContents(
    val manifestVersion: String,
    val crlSet: ByteArray,
)

/**
 * crlset.md "The archive": the bytes of a verified CRX after its header, read as a zip under seed-archive.md's "The zip
 * the loader reads" ([ZipArchive]), its offsets counted from the archive's first byte (B148). The central directory
 * takes at most [MAX_DIRECTORY_BYTES] and no other entry cap; every central-directory entry and its local header are
 * checked ([ZipArchive.readAll]), and only `crl-set` and `manifest.json` are inflated, each under the CRX cap. The
 * archive must hold exactly one entry of each name, compared byte for byte; every other entry (`LICENSE` and
 * `_metadata/` today) is signed and left unread, and seed-archive.md's entry-name rules do not apply. Anything else is
 * [CrlSetMalformedException].
 */
internal object CrxArchive {
    /** `MAX_CRX_BYTES` (32 MiB), crlset.md's cap on the CRX and on each entry read from its archive. */
    val MAX_CRX_BYTES: Long = RevoktLimits.MAX_CRX_BYTES

    /** The archive's central directory cap, the seed's 1 MiB (B148). */
    const val MAX_DIRECTORY_BYTES: Long = 1L shl 20

    const val CRL_SET: String = "crl-set"
    const val MANIFEST: String = "manifest.json"

    /** A zip's entry count is a `uint16`, so only the directory's bytes bound it. */
    private const val MAX_ENTRIES = 0xFFFF

    /**
     * The contents of the archive that is `crx[archiveOffset, crx.size)`, each entry inflated under [maxCrxBytes], or
     * [CrlSetMalformedException].
     */
    fun read(
        crx: ByteArray,
        archiveOffset: Int,
        maxCrxBytes: Long = MAX_CRX_BYTES,
    ): CrxContents {
        require(archiveOffset in 0..crx.size) { "the archive starts at $archiveOffset of ${crx.size} bytes" }
        val opener = { ByteArrayInputStream(crx, archiveOffset, crx.size - archiveOffset).source() }
        try {
            val zip =
                checkNotNull(ZipArchive.open(opener, ZipLimits(maxCrxBytes, MAX_ENTRIES, MAX_DIRECTORY_BYTES)))
            val crlSet = only(zip, CRL_SET)
            val manifest = only(zip, MANIFEST)
            var crlSetBytes: ByteArray? = null
            var manifestBytes: ByteArray? = null
            zip.readAll(listOf(crlSet to maxCrxBytes, manifest to maxCrxBytes)) { entry, bytes ->
                if (entry === crlSet) crlSetBytes = bytes else manifestBytes = bytes
            }
            return CrxContents(CrlSetManifest.version(checkNotNull(manifestBytes)), checkNotNull(crlSetBytes))
        } catch (e: ZipFormatException) {
            throw CrlSetMalformedException("the CRX archive: ${e.message}", e)
        } catch (e: EOFException) {
            throw CrlSetMalformedException("the CRX archive is cut short", e)
        }
    }

    /** The one entry of [zip] named exactly [name]. */
    private fun only(
        zip: ZipArchive,
        name: String,
    ): ZipEntry {
        val named = zip.entries.filter { it.name == name }
        if (named.size != 1) throw CrlSetMalformedException("${named.size} entries named ${printable(name)}, not one")
        return named[0]
    }
}
