// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.seed.parse

import dev.revokt.RevoktLimits
import dev.revokt.engine.zip.ZipArchive
import dev.revokt.engine.zip.ZipFormatException
import dev.revokt.engine.zip.ZipLimits
import dev.revokt.engine.zip.ZipTooLargeException
import okio.Source

/** A seed archive that is not one this reader accepts: `SEED_UNREADABLE` (spec §6.5). */
internal open class SeedFormatException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/** An archive over its total cap ([SeedArchive.MAX_BYTES]), or one that grew between reads: a source that may not end. */
internal class SeedTooLargeException(
    message: String,
    cause: Throwable? = null,
) : SeedFormatException(message, cause)

/** One central-directory entry of a seed archive: the shared zip reader's ([dev.revokt.engine.zip.ZipEntry]). */
internal typealias ZipEntry = dev.revokt.engine.zip.ZipEntry

/** The zip CRC-32: the shared zip reader's ([dev.revokt.engine.zip.Crc32]). */
internal typealias Crc32 = dev.revokt.engine.zip.Crc32

/** [name] with every character outside printable ASCII escaped, for a message ([dev.revokt.engine.zip.printable]). */
internal fun printable(name: String): String =
    dev.revokt.engine.zip
        .printable(name)

/**
 * A seed archive (spec §6.5 "Seed archive", "Entry names", "Entry caps") read over an [opener][open] that gives a fresh
 * stream on every call ([dev.revokt.SeedSource.open]). The zip itself is read by the shared [ZipArchive] under
 * seed-archive.md's "The zip the loader reads", with the seed's caps; this class adds the seed's entry-name rules (no
 * duplicate name, the fixed entries, `seed.json` first, the attachments) and turns every zip failure into
 * [SeedFormatException] (a source over its cap or one that grew into [SeedTooLargeException]), so a seed's zip fault is
 * `SEED_UNREADABLE` and never a store fault. Entries are looked up by exact name; their bytes are capped while inflated.
 */
internal class SeedArchive private constructor(
    private val zip: ZipArchive,
) {
    val entries: List<ZipEntry> get() = zip.entries

    private val byName: Map<String, ZipEntry> = entries.associateBy { it.name }

    /** The entry named exactly [name], or null. */
    fun entry(name: String): ZipEntry? = byName[name]

    /** Spec §6.5's first check: the first entry is `seed.json`, the one entry read before the fixed entries are checked. */
    fun requireFirst() {
        val first = entries.first()
        if (first.name != SEED_JSON) fail("the first entry is ${printable(first.name)}, not $SEED_JSON")
    }

    /**
     * Spec §6.5's check before any entry but `seed.json` is read: every fixed entry of [seedFormat] ([fixed]) is present,
     * and every other name is under `attachments/` (any other, a case variant, a directory entry or another format's
     * fixed entry included, is extra).
     */
    fun requireFixed(seedFormat: Long) {
        requireFirst()
        val fixed = fixed(seedFormat) ?: fail("seedFormat $seedFormat has no fixed entries")
        for (name in fixed) if (name !in byName) fail("no $name entry")
        entries.firstOrNull { it.name !in fixed && !it.name.startsWith(ATTACHMENTS) }?.let {
            fail("an extra entry ${printable(it.name)}")
        }
    }

    /**
     * The `attachments/<f>` entry of each of [filenames], in their order: spec §6.5's check once `records.json` is
     * verified and before any attachment is inflated. Every entry under `attachments/` must be one of them, and each
     * of them must be present.
     */
    fun attachments(filenames: List<String>): List<ZipEntry> {
        val expected = filenames.mapTo(LinkedHashSet()) { ATTACHMENTS + it }
        entries.firstOrNull { it.name.startsWith(ATTACHMENTS) && it.name !in expected }?.let {
            fail("an extra entry ${printable(it.name)}")
        }
        return expected.map { byName[it] ?: fail("no $it entry") }
    }

    /**
     * Streams the archive once and gives [consume] the bytes of each of [wanted] (an entry of this archive and its cap),
     * in offset order, each inflated under its cap; then reads to the end and checks the archive is the one [open]
     * read ([ZipArchive.read]). A null stream, a truncated one ([okio.EOFException]) and any rejected structure throw.
     */
    fun read(
        wanted: List<Pair<ZipEntry, Long>>,
        consume: (ZipEntry, ByteArray) -> Unit,
    ) {
        for ((entry, cap) in wanted) require(byName[entry.name] === entry && cap >= 0) { "not this archive's: $entry" }
        seedFaults { zip.read(wanted, consume) }
    }

    /**
     * One pass over every entry in offset order ([ZipArchive.readAll]): each local header checked against its
     * central-directory entry, the bytes of each of [wanted] inflated under its cap and given to [consume], every other
     * entry's data skipped, never inflated; then the re-open check as [read]'s. The archive-wide structure check of a
     * seed read (onecrl.md §2): a fault anywhere fails the whole seed.
     */
    fun readAll(
        wanted: List<Pair<ZipEntry, Long>>,
        consume: (ZipEntry, ByteArray) -> Unit,
    ) {
        for ((entry, cap) in wanted) require(byName[entry.name] === entry && cap >= 0) { "not this archive's: $entry" }
        seedFaults { zip.readAll(wanted, consume) }
    }

    companion object {
        const val SEED_JSON: String = "seed.json"
        const val RECORDS: String = "records.json"
        const val SIGNATURE: String = "signature"
        const val X5U: String = "x5u.pem"
        const val INDEX: String = "index.bin"
        const val ATTACHMENTS: String = "attachments/"

        const val ONECRL_RECORDS: String = "onecrl/records.json"
        const val ONECRL_SIGNATURE: String = "onecrl/signature"
        const val ONECRL_X5U: String = "onecrl/x5u.pem"

        /** Spec §6.5's fixed entries of `seedFormat` 1, in the writer's order. */
        val FIXED: Set<String> = linkedSetOf(SEED_JSON, RECORDS, SIGNATURE, X5U, INDEX)

        /** `seedFormat` 2's: format 1's, then the OneCRL part's (onecrl.md §2), in the writer's order. */
        val FIXED_2: Set<String> = FIXED + listOf(ONECRL_RECORDS, ONECRL_SIGNATURE, ONECRL_X5U)

        /** The fixed entries of [seedFormat], or null for a format this reader does not know. */
        fun fixed(seedFormat: Long): Set<String>? =
            when (seedFormat) {
                1L -> FIXED
                2L -> FIXED_2
                else -> null
            }

        /**
         * The most entries an archive may hold: `seedFormat` 2's fixed ones and one attachment per record the channel
         * may hold (`MAX_CHANGESET_RECORDS`, after channel filtering); any more is necessarily an extra entry. A
         * `seedFormat` 1 archive with more than its own fixed entries fails the entry-name rule instead.
         */
        val maxEntries: Int get() = FIXED_2.size + RevoktLimits.MAX_CHANGESET_RECORDS

        /**
         * The most bytes an archive may hold (the coordinator's decision on #138, kept on #223): a channel at today's
         * sizes (a 6 MB full and deltas of about 242 KB, docs/design/core-rationale.md §6.4) holds about 254 MB even at
         * the full `MAX_CHANGESET_RECORDS` of 1,024 records, and a real seed is far below that. It makes a source that never ends
         * fail closed: a larger archive is refused whole (`SEED_UNREADABLE`), never truncated.
         */
        const val MAX_BYTES: Long = 256L shl 20

        /** The most bytes the central directory may take: a real seed's takes about 40 KiB. */
        const val MAX_DIRECTORY_BYTES: Long = 1L shl 20

        /**
         * The archive [opener] opens, its end record and central directory read and checked, or null when [opener]
         * opens none. The stream is read to its end, once; an I/O failure is the caller's (an unreadable seed).
         */
        fun open(opener: () -> Source?): SeedArchive? = open(opener, MAX_BYTES)

        /** [open] with the total cap [maxBytes] in place of [MAX_BYTES]. */
        fun open(
            opener: () -> Source?,
            maxBytes: Long,
        ): SeedArchive? {
            val zip =
                seedFaults { ZipArchive.open(opener, ZipLimits(maxBytes, maxEntries, MAX_DIRECTORY_BYTES)) }
                    ?: return null
            val names = HashSet<String>()
            for (entry in zip.entries) if (!names.add(entry.name)) fail("a duplicate entry ${printable(entry.name)}")
            return SeedArchive(zip)
        }
    }
}

/** [block], its zip faults as seed faults: `SEED_UNREADABLE`, never a store fault (`SeedLoader`'s classification). */
private inline fun <T> seedFaults(block: () -> T): T =
    try {
        block()
    } catch (e: ZipTooLargeException) {
        throw SeedTooLargeException(e.message.orEmpty(), e)
    } catch (e: ZipFormatException) {
        throw SeedFormatException(e.message.orEmpty(), e)
    }

private fun fail(message: String): Nothing = throw SeedFormatException(message)
