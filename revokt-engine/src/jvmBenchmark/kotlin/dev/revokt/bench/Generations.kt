// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.bench

import dev.revokt.CrliteChannel
import dev.revokt.CrliteQuery
import dev.revokt.Dataset
import dev.revokt.FilterFormat
import dev.revokt.GenerationFiles
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.update.FilterRecord
import dev.revokt.engine.update.IndexBuild
import dev.revokt.engine.update.buildIndex
import okio.Buffer
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * The two generation sizes the benchmarks run over (#146): `compat`, the corpus's real compat full filter of 2026-10-17
 * (1.6 MB) and its real delta of 2026-10-21; and `default`, synthetic at the default channel's size (a 6 MB full and 8
 * deltas of 242 KB, docs/design/core-rationale.md §6.4), since no default filter is committed and the benchmarks fetch
 * nothing, as `StoreLoadTimeTest` does. Each is built as a sync installs it: `buildIndex` over its records, then
 * `GenerationFiles`.
 */
internal enum class BenchGeneration {
    COMPAT,
    DEFAULT,
    ;

    /** The JMH parameter value, and the name in the baseline. */
    val key: String get() = name.lowercase()

    /**
     * This generation's files. The synthetic `default` full filter holds a block for each issuer of [honest] and covers
     * each of their SCT logs over their timestamps, so an honest chain's query walks the ribbon columns of a
     * default-sized filter as it would on the real one; its deltas cover the same logs only after those timestamps, as a
     * real delta does, so they answer from coverage alone.
     */
    fun files(honest: Collection<CrliteQuery>): GenerationFiles =
        when (this) {
            COMPAT -> {
                generation(
                    CrliteChannel.COMPAT,
                    FilterFormat.V3,
                    linkedMapOf(
                        FilterRecord("full", "compat", false, COMPAT_FULL_AT, COMPAT_FULL) to
                            BenchInputs.resource("compat/$COMPAT_FULL"),
                        FilterRecord("delta", "compat", true, COMPAT_DELTA_AT, COMPAT_DELTA) to
                            BenchInputs.resource("compat/$COMPAT_DELTA"),
                    ),
                )
            }

            DEFAULT -> {
                val issuers = honest.map { it.issuerSpkiHash.toByteString() }.toSet()
                val logs = honest.flatMap { q -> q.scts.map { it.logId.toByteString() to it.timestampMillis } }
                val first = logs.minOf { it.second } - DAY
                val last = logs.maxOf { it.second } + DAY
                val covered = logs.map { it.first }.toSortedSet()
                val records = linkedMapOf<FilterRecord, ByteArray>()
                records[FilterRecord("full", "default", false, 1, "full.filter")] =
                    SyntheticFilter.write(DEFAULT_FULL_BYTES, issuers, covered, first, last)
                for (i in 1..DEFAULT_DELTAS) {
                    val from = last + i * DAY
                    records[FilterRecord("delta-$i", "default", true, 1L + i, "delta-$i.filter.delta")] =
                        SyntheticFilter.write(DEFAULT_DELTA_BYTES, issuers, covered, from, from + DAY - 1)
                }
                generation(CrliteChannel.DEFAULT, FilterFormat.V4, records)
            }
        }

    private fun generation(
        channel: CrliteChannel,
        format: FilterFormat,
        records: Map<FilterRecord, ByteArray>,
    ): GenerationFiles {
        val built = buildIndex(records.keys.toList(), channel) { records.getValue(it) }
        check(built is IndexBuild.Built) { "the $key generation builds no index: $built" }
        val files = linkedMapOf(INDEX to built.index)
        for (placed in built.filters) files[placed.name] = records.getValue(placed.record)
        return GenerationFiles("bench-$key", Dataset.CRLITE, format, files, BenchInputs.NOW - HOUR)
    }

    private companion object {
        const val INDEX = "index.bin"
        const val COMPAT_FULL = "20261017-1-compat.filter"
        const val COMPAT_DELTA = "20261021-1-compat.filter.delta"
        const val COMPAT_FULL_AT = 1_792_241_654_000L
        const val COMPAT_DELTA_AT = 1_792_587_524_000L
        const val DEFAULT_FULL_BYTES = 6_000_000
        const val DEFAULT_DELTA_BYTES = 242_000
        const val DEFAULT_DELTAS = 8
        const val HOUR = 3_600_000L
        const val DAY = 86_400_000L
    }
}

/**
 * A v4 clubcard (spec §6.3) of about a given size, as `StoreLoadTimeTest` writes one: [RANK] approximate columns and an
 * exact column of pseudo-random words over [BLOCKS] blocks, so its decode is the bulk `LongArray` read that dominates a
 * real filter's and its queries walk columns of the real size. The blocks are the given issuers and filler ids, sorted
 * as the index requires; every block's `m` stays [WORDS_PER_EQUATION] words inside its slice, so an equation never reads
 * past it.
 */
internal object SyntheticFilter {
    private const val RANK = 8
    private const val BLOCKS = 256
    private const val EXACT_WORDS_PER_BLOCK = 64
    private const val WORDS_PER_EQUATION = 4
    private const val ID_BYTES = 32
    private const val GOLDEN = -0x61c8864680b583ebL

    fun write(
        bytes: Int,
        issuers: Set<ByteString>,
        logs: Collection<ByteString>,
        low: Long,
        high: Long,
    ): ByteArray {
        val words = bytes / (Long.SIZE_BYTES * RANK)
        val per = words / BLOCKS
        val ids = (issuers + filler(BLOCKS - issuers.size, issuers)).sorted()
        val b = Buffer().writeByte(4).writeByte(0)
        b.writeShort(logs.size)
        for (log in logs) b.write(log).writeLong(low).writeLong(high)
        b.writeInt(ids.size)
        ids.forEachIndexed { k, id ->
            b.write(id)
            b.writeInt(per - WORDS_PER_EQUATION).writeByte(RANK).writeInt(k * per)
            b.writeInt(EXACT_WORDS_PER_BLOCK - WORDS_PER_EQUATION).writeInt(k * EXACT_WORDS_PER_BLOCK)
            b.writeByte(0)
            b.writeShort(0)
        }
        b.writeByte(RANK)
        repeat(RANK) { c -> column(b, per * ids.size, c) }
        column(b, EXACT_WORDS_PER_BLOCK * ids.size, RANK)
        return b.readByteArray()
    }

    private fun column(
        b: Buffer,
        words: Int,
        seed: Int,
    ) {
        b.writeInt(words)
        for (w in 0 until words) b.writeLong(w.toLong() * GOLDEN + seed)
    }

    /** [n] ids distinct from [taken]: a counter in the first two bytes. */
    private fun filler(
        n: Int,
        taken: Set<ByteString>,
    ): List<ByteString> =
        generateSequence(0) { it + 1 }
            .map { k ->
                ByteArray(ID_BYTES)
                    .also {
                        it[0] = (k ushr Byte.SIZE_BITS).toByte()
                        it[1] = k.toByte()
                    }.toByteString()
            }.filter { it !in taken }
            .take(n)
            .toList()
}
