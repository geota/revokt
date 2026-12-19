// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 cannot read the 2.4 stdlib's metadata and reports the code after a non-local return in a lambda as
// unreachable (as in SeedLoader); kotlinc's own check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.engine.seed

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.FilterFormat
import dev.revokt.RevoktLimits
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.engine.c2sp.C2spIndex
import dev.revokt.engine.fetch.CrliteRecord
import dev.revokt.engine.fetch.CrliteSchema
import dev.revokt.engine.fetch.RecordCheck
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.onecrl.OneCrlRecords
import dev.revokt.engine.seed.parse.SeedArchive
import dev.revokt.engine.seed.parse.SeedFormatException
import dev.revokt.engine.seed.parse.SeedHeader
import dev.revokt.engine.seed.parse.ZipEntry
import dev.revokt.engine.store.BlobWrite
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.update.FilterRecord
import dev.revokt.engine.update.IndexBuild
import dev.revokt.engine.update.PlacedFilter
import dev.revokt.engine.update.Placement
import dev.revokt.engine.update.placeFilters
import dev.revokt.engine.update.toFilterRecord
import dev.revokt.engine.verify.X5uPath
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import okio.ByteString
import java.security.MessageDigest

/**
 * A seed header that passed `start()`'s read (#567): its [seedFormat], and the archive the same attempt's load continues
 * from ([SeedReader.read]), so the header and the load are one read of one archive. Immutable; held by the attempt.
 */
internal class PassedHeader internal constructor(
    internal val opened: SeedReader.Opened.Header,
) {
    val seedFormat: Int get() = opened.seedFormat
}

/**
 * One read of a seed archive, shared by both parts' loads of one logical seed load (onecrl.md §2 "The seed",
 * seed-archive.md): the start task's store step, `sync()`'s re-check, `resetState()`'s re-run, the job's self-load. Every
 * part reads this one archive, whose identity (its size and central directory) every later read of it re-checks, and
 * every archive-wide check is done here, before either part loads: a fault of the archive is [Ended], `SEED_UNREADABLE`
 * for both. Only a part's own signature, payload, validity or schema fault is that part's alone ([Part.Faulted]).
 */
internal sealed interface SeedRead {
    /** The seed loads no part: [kind] says why; [seedChannel] is `seed.json`'s channel for a mismatch. */
    class Ended(
        val kind: Kind,
        val detail: String,
        val cause: Throwable? = null,
        val seedChannel: String? = null,
    ) : SeedRead {
        /** [cause] when it is fatal (a verifier's or the source's `OutOfMemoryError`): the logical load's fatal. */
        val fatal: Throwable? get() = cause?.takeIf(::isFatal)

        override fun toString(): String = "Ended($kind: $detail)"
    }

    enum class Kind { ABSENT, CHANNEL_MISMATCH, UNREADABLE }

    /**
     * The archive read and checked whole: `seed.json` and the fixed entries of its [seedFormat], every local header (no
     * body inflated but the fixed entries), and, once the `CRLITE` part's records verify and place, the `attachments/`
     * entries exactly its placed records' filenames. [crlite] and [oneCrl] (null for `seedFormat` 1) are each verified or
     * faulted on their own.
     */
    class Read(
        val archive: SeedArchive,
        val seedFormat: Int,
        val filterFormat: FilterFormat,
        val crlite: Part<CrlitePart>,
        val oneCrl: Part<VerifiedPart>?,
        /** The `CRLITE` store the commit gate stages each verified attachment into as its blob; null stages nothing. */
        private val blobs: StoreLayout? = null,
    ) : SeedRead {
        /**
         * A fault of the archive found by [commitGate]: once it is set neither part writes; the blobs the pass staged
         * before it stay.
         */
        @Volatile
        var archiveFault: String? = null
            private set

        /**
         * A fault of the blob store while [commitGate] staged the `CRLITE` part's attachments: the `CRLITE` install's
         * store failure. The archive was still checked whole, so it does not stop the `ONECRL` part.
         */
        @Volatile
        var stagingFault: Throwable? = null
            private set

        /**
         * The SHA-256s of staged blobs that replaced a stored blob that did not re-hash: store faults to count once, an
         * [archiveFault] after them included, since the repair stays.
         */
        val rewritten: MutableSet<ByteString> = LinkedHashSet()

        /** Whether the archive's fault has been reported (once, as the seed's, `CRLITE`'s), so no other part repeats it. */
        private var reported = false

        /** Claims the one report of [archiveFault]: true for the first caller only. */
        @Synchronized
        fun claimReport(): Boolean = !reported.also { reported = true }

        /**
         * Whether the `CRLITE` part's install activated its generation on the engine (whatever followed): `resetState()`
         * then completes its swap, never leaving the engine beside the old snapshot.
         */
        @Volatile
        var crliteActivated = false
            private set

        /**
         * The first fatal error a load of this read met (a staging write's or the archive's, noted when it happens; an
         * installer's, a store's, a coverage getter's, noted as its load ends); null if none. A later fault never
         * replaces it.
         */
        @Volatile
        var fatal: Throwable? = null
            private set

        /** Notes [t], a fatal cause a load of this read ended with ([fatal]); the first one is kept. */
        fun noteFatal(t: Throwable) {
            if (fatal == null) fatal = t
        }

        /** Notes that the `CRLITE` install activated ([crliteActivated]). */
        fun noteActivated() {
            crliteActivated = true
        }

        /** Whether [commitGate] has passed over the archive: once, and once more to stage ([commitGate]). */
        private var gated = false

        /** Whether [commitGate] staged the `CRLITE` part's attachments as blobs: only for that part's install. */
        var staged = false
            private set

        /**
         * The rest of the logical load, run by the `CRLITE` install between its `prepare` and its `activate` (write
         * everything, then activate once; onecrl.md §2): the other parts' writes, so the activation and its publish carry
         * every dataset. False stops the activation. Set by the runtime before the load; none by default.
         */
        @Volatile
        var beforeActivate: () -> Boolean = { true }

        /**
         * The check that precedes every write of either part but the blobs it stages itself (verify all, then commit;
         * onecrl.md §2): one pass over the whole archive that inflates every attachment of the `CRLITE` part's placed
         * records under its cap, checks it against its signed size and SHA-256, and stages it into [blobs] as its
         * content-addressed blob, when [stage] (the first writer is that part's install); every local header again; and
         * the archive's identity at its end and its close. A staged blob makes nothing live: it is new and unnamed
         * until this install's pointer flips, or it restores one a stored generation names, missing or damaged, with
         * the bytes that name promises. So it is written before the archive's end, and an [archiveFault] after it
         * leaves it stored (store.md, B176). The `CRLITE` install reads the staged blobs, never the archive; when an
         * earlier write of the load ran the pass without staging, the install's call runs it once more, staging. A blob
         * write that fails stops further writes but not the pass, so the pass always reaches its end and its close, and
         * a fault of the source there still wins ([archiveFault]); the store's fault is [stagingFault]. It runs before
         * the load's first other write (at most twice, as above), so a load that writes nothing inflates no attachment
         * (the fixed entries were inflated by the read). Returns [archiveFault], null when the archive passed. With the
         * `CRLITE` part faulted, no signed record binds the bodies: the pass checks the structure and identity alone.
         */
        @Synchronized
        @Suppress("TooGenericExceptionCaught") // §6.5: any throwable of the source is the archive's fault.
        fun commitGate(stage: Boolean = false): String? {
            // A pass that staged nothing (an adopt went first, and the engine then refused its generation) is passed
            // once more for the install that follows in the same load: staging, still before that install's first write.
            val restage = gated && stage && !staged && archiveFault == null && blobs != null
            if (gated && !restage) return archiveFault
            gated = true
            staged = stage && blobs != null
            try {
                val part = (crlite as? Part.Verified)?.value
                val records =
                    part
                        ?.attachments
                        ?.zip(part.signedPlaced)
                        ?.toMap()
                        .orEmpty()
                val wanted = records.map { (e, r) -> e to minOf(r.attachment.size, RevoktLimits.MAX_FILTER_BYTES) }
                archive.readAll(wanted) { entry, bytes ->
                    val r = records.getValue(entry)
                    val sha256 = MessageDigest.getInstance("SHA-256").digest(bytes)
                    if (bytes.size.toLong() != r.attachment.size ||
                        !r.attachment.sha256.rangeEquals(0, sha256, 0, sha256.size)
                    ) {
                        throw SeedFormatException(
                            "attachments/${r.attachment.filename} does not match its signed size and hash",
                        )
                    }
                    stage(bytes, r.attachment.sha256)
                }
            } catch (t: Throwable) {
                restoreInterrupt(t)
                archiveFault = t.message ?: t.toString()
                if (isFatal(t)) {
                    noteFatal(t)
                    throw t
                }
            }
            return archiveFault
        }

        /** [bytes] (SHA-256 [sha256]) staged as its blob, unless a staging write failed already. */
        @Suppress("TooGenericExceptionCaught") // A failed write is the store's: the pass goes on to its end.
        private fun stage(
            bytes: ByteArray,
            sha256: ByteString,
        ) {
            val store = blobs?.takeIf { staged } ?: return
            if (stagingFault != null) return
            try {
                if (store.putBlob(bytes) == BlobWrite.REWRITTEN) rewritten += sha256
            } catch (t: Throwable) {
                // A fatal one too is the store's: the install throws it as its store step, counted as main counts a
                // blob write's (§6.5); the pass goes on to its end, writing nothing more. A fatal one is noted at once
                // ([fatal]): nothing after it writes or activates (resetState()).
                restoreInterrupt(t)
                stagingFault = t
                if (isFatal(t)) noteFatal(t)
            }
        }

        override fun toString(): String = "Read(seedFormat $seedFormat, crlite $crlite, oneCrl $oneCrl)"
    }

    /** One part's read: [Verified], or [Faulted] by a fault of its own entries. */
    sealed interface Part<out T> {
        class Verified<out T>(
            val value: T,
        ) : Part<T> {
            override fun toString(): String = "Verified"
        }

        class Faulted(
            val detail: String,
            val cause: Throwable?,
        ) : Part<Nothing> {
            override fun toString(): String = "Faulted($detail)"
        }
    }
}

/**
 * A part's three signed entries once verified ([verifySignedRecords]): its records, `<ts>`, the x5u path, the raw
 * signature text and the `records.json` bytes as signed.
 */
internal class VerifiedPart(
    val records: List<JsonObject>,
    val timestamp: Long,
    val path: X5uPath,
    val signature: ByteArray,
    val recordsJson: ByteArray,
)

/**
 * The `CRLITE` part once verified, schema-checked and placed: [signed], `index.bin` as shipped, the channel's records,
 * the placed filters and their signed records in placement order, and the `attachments/` entries of those records.
 */
internal class CrlitePart(
    val signed: VerifiedPart,
    val index: ByteArray,
    val crlite: List<CrliteRecord>,
    val records: List<FilterRecord>,
    val placed: List<PlacedFilter>,
    val signedPlaced: List<CrliteRecord>,
    val attachments: List<ZipEntry>,
)

/**
 * Reads [source] into a [SeedRead] for the configured [channel], under [pins], with the filter formats [formats] the
 * engine lists and the record cap [maxChangesetRecords]. Blocking; every throwable is caught (an `OutOfMemoryError`
 * included, §6.5), a thread's interrupt kept.
 */
@Suppress("LongParameterList") // The source, its checks' inputs and the engine's formats.
internal class SeedReader(
    private val source: SeedSource,
    private val formats: Set<FilterFormat>,
    private val verifier: SignatureVerifier,
    private val pins: Set<ByteString>,
    private val channel: CrliteChannel,
    private val maxChangesetRecords: Int,
    /** The `CRLITE` store the read's commit gate stages verified attachments into ([SeedRead.Read.commitGate]). */
    private val blobs: StoreLayout? = null,
) {
    /**
     * The header read alone (§5.1 `start()`): the archive's end record and central directory, `seed.json` and its checks,
     * the fixed entries of its `seedFormat` ([SeedArchive.requireFixed]) and the channel; nothing else is inflated. Null
     * when the header passes, after [passed] is given it: the caller's, for that attempt's [read] to continue from
     * (#567). Nothing is kept here.
     */
    @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable.
    fun header(passed: (PassedHeader) -> Unit = {}): SeedRead.Ended? =
        try {
            when (val opened = open()) {
                is Opened.Ended -> opened.ended
                is Opened.Header -> null.also { passed(PassedHeader(opened)) }
            }
        } catch (t: Throwable) {
            restoreInterrupt(t)
            SeedRead.Ended(SeedRead.Kind.UNREADABLE, t.message ?: t.toString(), t)
        }

    /**
     * The whole read: the header ([header]), then one pass over every entry in offset order, each local header checked
     * against its central-directory entry and only the fixed entries inflated, under their caps; then each part's own
     * checks ([crlite], [oneCrl]); then the `attachments/` entries against the `CRLITE` part's placed records, when they
     * verify and place. A fault outside a part's own checks is [SeedRead.Ended]. With [from], the archive whose header
     * passed is not opened again: the read continues from it, so every later re-open must find its size and central
     * directory, a seed replaced in between is `SEED_UNREADABLE`, and the load reads the `seedFormat` that header named.
     */
    @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable.
    fun read(from: PassedHeader? = null): SeedRead =
        try {
            when (val opened = from?.opened ?: open()) {
                is Opened.Ended -> opened.ended
                is Opened.Header -> whole(opened)
            }
        } catch (e: SeedFormatException) {
            SeedRead.Ended(SeedRead.Kind.UNREADABLE, e.message.orEmpty(), e)
        } catch (t: Throwable) {
            restoreInterrupt(t)
            SeedRead.Ended(SeedRead.Kind.UNREADABLE, "the read threw: $t", t)
        }

    internal sealed interface Opened {
        class Header(
            val archive: SeedArchive,
            val seedFormat: Int,
            val filterFormat: FilterFormat,
        ) : Opened

        class Ended(
            val ended: SeedRead.Ended,
        ) : Opened
    }

    /** The archive and its header, checked; seed faults throw [SeedFormatException]. */
    private fun open(): Opened {
        val archive =
            SeedArchive.open(source::open)
                ?: return Opened.Ended(SeedRead.Ended(SeedRead.Kind.ABSENT, "the seed source opened no archive"))
        archive.requireFirst()
        var bytes: ByteArray? = null
        val entry = checkNotNull(archive.entry(SeedArchive.SEED_JSON))
        archive.read(listOf(entry to SeedHeader.MAX_BYTES)) { _, b -> bytes = b }
        val header = SeedHeader.read(checkNotNull(bytes))
        val formats = SeedLoader.SEED_FORMATS
        if (header.seedFormat !in formats) fail("seedFormat ${header.seedFormat}; this engine reads $formats")
        if (header.engineFloor > SeedLoader.ENGINE_LEVEL) {
            fail("engineFloor ${header.engineFloor} is above this engine's level")
        }
        if (header.dataset != Dataset.CRLITE.name) fail("dataset ${header.dataset}, not ${Dataset.CRLITE.name}")
        val format =
            FilterFormat.entries.firstOrNull { it.name == header.filterFormat }
                ?: fail("filterFormat ${header.filterFormat} is not a filter format")
        if (format !in this.formats) fail("filterFormat $format is not in the engine's ${this.formats}")
        archive.requireFixed(header.seedFormat)
        if (header.channel != channel.name) {
            val message = "the seed is for ${header.channel}, the configured channel is ${channel.name}"
            return Opened.Ended(SeedRead.Ended(SeedRead.Kind.CHANNEL_MISMATCH, message, seedChannel = header.channel))
        }
        return Opened.Header(archive, header.seedFormat.toInt(), format)
    }

    private fun whole(opened: Opened.Header): SeedRead.Read {
        val archive = opened.archive
        val fixed = HashMap<String, ByteArray>()
        val caps = CAPS.filterKeys { it in checkNotNull(SeedArchive.fixed(opened.seedFormat.toLong())) }
        archive.readAll(caps.map { (name, cap) -> checkNotNull(archive.entry(name)) to cap }) { e, b ->
            fixed[e.name] = b
        }
        val crlite = part { crlite(archive, fixed) }
        val oneCrl =
            if (opened.seedFormat == 2) part { oneCrl(fixed) } else null
        return SeedRead.Read(archive, opened.seedFormat, opened.filterFormat, crlite, oneCrl, blobs)
    }

    /**
     * The `CRLITE` part: its entries verified, the records through the schema and the placement, each placed record's
     * signed size within `MAX_FILTER_BYTES`; then, an archive check, the `attachments/` entries exactly the placed
     * records' filenames ([SeedArchive.attachments], which throws past this part's faults).
     */
    private fun crlite(
        archive: SeedArchive,
        fixed: Map<String, ByteArray>,
    ): CrlitePart {
        val signed = signed(fixed, SeedArchive.RECORDS, SeedArchive.SIGNATURE, SeedArchive.X5U)
        val crlite =
            when (val check = CrliteSchema.check(signed.records, channel, maxChangesetRecords)) {
                is RecordCheck.Passed -> check.records
                is RecordCheck.Rejected -> fail("records.json fails the schema: ${check.detail}")
            }
        val records = crlite.map { it.toFilterRecord() }
        val placed =
            when (val placement = placeFilters(records, channel)) {
                is Placement.Placed -> placement.filters
                is IndexBuild.Refused -> fail("records.json builds no generation: $placement")
            }
        val byId = crlite.associateBy { it.id }
        val signedPlaced = placed.map { byId.getValue(it.record.id) }
        signedPlaced.firstOrNull { it.attachment.size > RevoktLimits.MAX_FILTER_BYTES }?.let {
            fail("${it.id} declares ${it.attachment.size} bytes, over MAX_FILTER_BYTES")
        }
        val entries =
            try {
                archive.attachments(placed.map { it.record.filename })
            } catch (e: SeedFormatException) {
                throw ArchiveFault(e)
            }
        return CrlitePart(signed, fixed.getValue(SeedArchive.INDEX), crlite, records, placed, signedPlaced, entries)
    }

    /** The `ONECRL` part: its entries verified, the records through the OneCRL schema (a record giving no entry is kept). */
    private fun oneCrl(fixed: Map<String, ByteArray>): VerifiedPart {
        val signed = signed(fixed, SeedArchive.ONECRL_RECORDS, SeedArchive.ONECRL_SIGNATURE, SeedArchive.ONECRL_X5U)
        val read = OneCrlRecords.read(signed.records)
        if (read is OneCrlRecords.Read.Rejected) fail("onecrl/records.json fails the schema: ${read.detail}")
        return signed
    }

    /** A part's three entries through [verifySignedRecords]. */
    private fun signed(
        fixed: Map<String, ByteArray>,
        records: String,
        signature: String,
        x5u: String,
    ): VerifiedPart {
        val recordsJson = fixed.getValue(records)
        val raw = fixed.getValue(signature)
        val verified = verifySignedRecords(recordsJson, raw, fixed.getValue(x5u), pins, verifier)
        return VerifiedPart(verified.records, verified.timestamp, verified.path, raw, recordsJson)
    }

    /** [block] as one part's checks: its seed fault is [SeedRead.Part.Faulted]; an [ArchiveFault] or any other throw is not. */
    private inline fun <T> part(block: () -> T): SeedRead.Part<T> =
        try {
            SeedRead.Part.Verified(block())
        } catch (e: ArchiveFault) {
            throw e
        } catch (e: SeedFormatException) {
            SeedRead.Part.Faulted(e.message.orEmpty(), e)
        }

    /** An archive fault found inside a part's checks: it fails the whole read, never the part alone. */
    private class ArchiveFault(
        cause: SeedFormatException,
    ) : SeedFormatException(cause.message.orEmpty(), cause)

    private companion object {
        /** Each fixed entry's cap while it is inflated (spec §6.5 "Entry caps"); `seed.json` is read by the header. */
        val CAPS: Map<String, Long> =
            linkedMapOf(
                SeedArchive.SEED_JSON to SeedHeader.MAX_BYTES,
                SeedArchive.RECORDS to RevoktLimits.MAX_JSON_BYTES,
                SeedArchive.SIGNATURE to SeedLoader.MAX_SIGNATURE_BYTES,
                SeedArchive.X5U to RevoktLimits.MAX_X5U_BYTES,
                SeedArchive.INDEX to C2spIndex.MAX_BYTES.toLong(),
                SeedArchive.ONECRL_RECORDS to RevoktLimits.MAX_JSON_BYTES,
                SeedArchive.ONECRL_SIGNATURE to SeedLoader.MAX_SIGNATURE_BYTES,
                SeedArchive.ONECRL_X5U to RevoktLimits.MAX_X5U_BYTES,
            )
    }
}

private fun fail(message: String): Nothing = throw SeedFormatException(message)

/**
 * The fatal error this logical load has seen so far, the one slot `resetState()` checks before every commit point: a
 * read's [SeedRead.Read.fatal], or an ended read's fatal cause; null when none, or with no read.
 */
internal fun SeedRead?.fatalSeen(): Throwable? =
    when (this) {
        is SeedRead.Read -> fatal
        is SeedRead.Ended -> fatal
        null -> null
    }
