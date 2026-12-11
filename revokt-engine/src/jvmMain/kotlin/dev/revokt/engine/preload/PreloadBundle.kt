// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.preload

import dev.revokt.engine.zip.ZipArchive
import dev.revokt.engine.zip.ZipEntry
import dev.revokt.engine.zip.ZipFormatException
import dev.revokt.engine.zip.ZipLimits
import okio.ByteString
import okio.ByteString.Companion.toByteString
import okio.source
import java.io.ByteArrayInputStream
import java.io.EOFException

/**
 * Spec §7.4 "The bundle": Mozilla's `security-state--intermediates.zip`, an unsigned body read as a zip under
 * seed-archive.md's "The zip the loader reads" ([ZipArchive]) with at most 2 × the preload record cap + 1
 * central-directory entries in a central directory of at most [DIRECTORY_BYTES_PER_ENTRY] bytes per entry allowed (in
 * place of its 1 MiB); seed-archive.md's entry-name rules do not apply. For each record only the entries whose name is
 * exactly the record's `id` are read, and their bytes count only when they match the record's signed size and SHA-256;
 * an entry named otherwise (Mozilla's `<id>.meta.json` among them) is never inflated, though its local header is
 * checked against its central-directory entry as every entry's is ([ZipArchive.readAll], B148).
 *
 * The bundle is read twice, both passes over the same bytes in memory: the first checks every entry's local header
 * and inflates and hashes each wanted entry, keeping nothing but which records matched; only when that whole pass reads
 * does the second give the matching entries' bytes, one at a time. So a bundle that fails to read anywhere gives
 * nothing ([BundleUnreadable]) and every attachment is fetched per record. An entry declaring another size than its
 * record's signed size is not wanted, so it is never inflated.
 */
internal object PreloadBundle {
    /** The central directory's bytes allowed per entry allowed: 2,097,280 bytes for 16,385 entries at the default cap. */
    const val DIRECTORY_BYTES_PER_ENTRY: Long = 128

    /** The zip caps for [maxRecords], the preload record cap as configured, and [maxBytes], the bundle body's cap. */
    fun limits(
        maxRecords: Int,
        maxBytes: Long,
    ): ZipLimits {
        val entries = 2L * maxRecords + 1
        val count = entries.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        return ZipLimits(maxBytes, count, DIRECTORY_BYTES_PER_ENTRY * entries)
    }

    /** The bundle's structure or a wanted entry does not read: nothing more of it is used. */
    class BundleUnreadable(
        message: String,
        cause: Throwable,
    ) : Exception(message, cause)

    /**
     * Reads [bundle] under [limits] and gives [found] each of [wanted] whose entry, named exactly its `id`, inflates to
     * its signed size and SHA-256, with those bytes, in the bundle's offset order. [found] runs only once the whole
     * bundle has read, so a [BundleUnreadable] gives nothing. A throw from [found] propagates as it is.
     */
    fun read(
        bundle: ByteString,
        wanted: List<PreloadRecord>,
        limits: ZipLimits,
        found: (PreloadRecord, ByteArray) -> Unit,
    ) {
        val bytes = bundle.toByteArray()
        val opener = { ByteArrayInputStream(bytes).source() }
        val zip = unreadable { checkNotNull(ZipArchive.open(opener, limits)) }
        val byName = wanted.groupBy { it.id }
        val candidates = LinkedHashMap<ZipEntry, List<PreloadRecord>>()
        for (entry in zip.entries) {
            val records = byName[entry.name]?.filter { it.size == entry.size }.orEmpty()
            if (records.isNotEmpty()) candidates[entry] = records
        }
        val matched = LinkedHashMap<ZipEntry, List<PreloadRecord>>()
        unreadable {
            zip.readAll(candidates.keys.map { it to it.size }) { entry, data ->
                val sha256 = data.toByteString().sha256()
                val matching = candidates.getValue(entry).filter { it.sha256 == sha256 }
                if (matching.isNotEmpty()) matched[entry] = matching
            }
        }
        if (matched.isEmpty()) return
        try {
            unreadable {
                zip.readAll(matched.keys.map { it to it.size }) { entry, data ->
                    @Suppress("TooGenericExceptionCaught") // found's own throw, a store's, is not the bundle's.
                    try {
                        matched.getValue(entry).forEach { found(it, data) }
                    } catch (t: Throwable) {
                        throw FoundThrew(t)
                    }
                }
            }
        } catch (
            @Suppress("SwallowedException") e: FoundThrew, // It only carries its cause, rethrown as it is.
        ) {
            throw checkNotNull(e.cause)
        }
    }

    /** A throw from `found`, carried past the zip catch so it is never taken for an unreadable bundle. */
    private class FoundThrew(
        cause: Throwable,
    ) : RuntimeException(cause)

    /** [block], a zip read: a [ZipFormatException] or a cut-short body is [BundleUnreadable]. */
    private inline fun <T> unreadable(block: () -> T): T =
        try {
            block()
        } catch (e: ZipFormatException) {
            throw BundleUnreadable("the bundle: ${e.message}", e)
        } catch (e: EOFException) {
            throw BundleUnreadable("the bundle is cut short", e)
        }
}
