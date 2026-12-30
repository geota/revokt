// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 resolves types with a Kotlin 2.0 compiler that cannot read the 2.4 stdlib's metadata, so it reports the code
// after an inline lambda's non-local return or `Nothing` call as unreachable; kotlinc's own unreachable-code check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.engine.seed

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.FilterFormat
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.RevocationEngine
import dev.revokt.RevoktLimits
import dev.revokt.RevoktLogger
import dev.revokt.RevoktWarning
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.clubcard.RevoktInternalApi
import dev.revokt.clubcard.api.ClubcardFilters
import dev.revokt.clubcard.api.ClubcardFormatException
import dev.revokt.clubcard.port.Encoding
import dev.revokt.engine.c2sp.C2spIndex
import dev.revokt.engine.fetch.CrliteRecord
import dev.revokt.engine.fetch.CrliteSchema
import dev.revokt.engine.fetch.RecordCheck
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.onecrl.OneCrlRecords
import dev.revokt.engine.parse.X5uPem
import dev.revokt.engine.parse.X5uPemRead
import dev.revokt.engine.seed.parse.SeedArchive
import dev.revokt.engine.seed.parse.SeedFormatException
import dev.revokt.engine.seed.parse.SeedHeader
import dev.revokt.engine.seed.parse.ZipEntry
import dev.revokt.engine.store.BlobWrite
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.FilterRead
import dev.revokt.engine.update.IndexBuild
import dev.revokt.engine.update.InstallCancelled
import dev.revokt.engine.update.InstallResult
import dev.revokt.engine.update.PendingGeneration
import dev.revokt.engine.update.PlacedFilter
import dev.revokt.engine.update.Placement
import dev.revokt.engine.update.Publication
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.update.StoreReadThrew
import dev.revokt.engine.update.StoredGeneration
import dev.revokt.engine.update.StoredServe
import dev.revokt.engine.update.blob
import dev.revokt.engine.update.blobsMatch
import dev.revokt.engine.update.buildIndex
import dev.revokt.engine.update.install
import dev.revokt.engine.update.installRecords
import dev.revokt.engine.update.loadFiles
import dev.revokt.engine.update.place
import dev.revokt.engine.update.placeFilters
import dev.revokt.engine.update.pruneAfter
import dev.revokt.engine.update.publishStored
import dev.revokt.engine.update.reflip
import dev.revokt.engine.update.serveStored
import dev.revokt.engine.update.servedFile
import dev.revokt.engine.update.stored
import dev.revokt.engine.update.toFilterFormat
import dev.revokt.engine.update.toFilterRecord
import dev.revokt.engine.verify.ContentSignature
import dev.revokt.engine.verify.RawSignature
import dev.revokt.engine.verify.X5uChainResult
import dev.revokt.engine.verify.X5uPath
import dev.revokt.engine.verify.X5uValidity
import dev.revokt.engine.verify.checkValidity
import dev.revokt.engine.verify.validateX5uChain
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * How one seed load ended (spec §6.5 "Seed archive", §4 S bullet, §5.1): typed, so the start task (#143, #147) maps it
 * to its diagnostics and lifecycle. [storeFailures] is what the load adds to `storeFailures`; [warnings] are the
 * runtime warnings it raised (`SEED_UNREADABLE`, `SEED_CHANNEL_MISMATCH`).
 */
internal sealed interface SeedLoad {
    val storeFailures: Int
    val warnings: List<RevoktWarning>

    /** The `updater.json` record this load wrote at `sync()`'s re-check, or null when it wrote none. */
    val written: UpdaterRecord? get() = null

    /** The source opened no archive: there is no seed. */
    class Absent(
        override val storeFailures: Int = 0,
    ) : SeedLoad {
        override val warnings: List<RevoktWarning> get() = emptyList()

        override fun toString(): String = "Absent"
    }

    /**
     * The seed's `seedFormat` carries no part for this loader's dataset (a `seedFormat` 1 seed has no `ONECRL` part,
     * onecrl.md §2): nothing was read past the header, nothing installed, and nothing is wrong.
     */
    class NoPart : SeedLoad {
        override val storeFailures: Int get() = 0
        override val warnings: List<RevoktWarning> get() = emptyList()

        override fun toString(): String = "NoPart"
    }

    /** `seed.json` names [seedChannel], not the configured channel: `SEED_CHANNEL_MISMATCH`, which `start()` throws. */
    class ChannelMismatch(
        val seedChannel: String,
        override val warnings: List<RevoktWarning>,
    ) : SeedLoad {
        override val storeFailures: Int get() = 0

        override fun toString(): String = "ChannelMismatch($seedChannel)"
    }

    /**
     * The seed is not one this engine loads: `SEED_UNREADABLE`, and the seed is ignored. Nothing was installed. [archive]
     * when the fault is the whole archive's (its header, its structure or its identity), not one part's own (#567).
     */
    class Unreadable(
        val detail: String,
        val cause: Throwable?,
        override val storeFailures: Int,
        override val warnings: List<RevoktWarning>,
        val archive: Boolean = false,
    ) : SeedLoad {
        override fun toString(): String = "Unreadable($detail)"
    }

    /**
     * The live or a stored generation is not older than the seed (§5.1 "unless the stored generation is `SIGNED` and not
     * older than the seed"; every generation is signed, #218): nothing was written or installed. [storedTimestampMillis]
     * is its timestamp.
     */
    class Skipped(
        val seedTimestampMillis: Long,
        val storedTimestampMillis: Long,
        override val storeFailures: Int,
        override val written: UpdaterRecord? = null,
    ) : SeedLoad {
        override val warnings: List<RevoktWarning> get() = emptyList()

        override fun toString(): String = "Skipped(seed $seedTimestampMillis, stored $storedTimestampMillis)"
    }

    /**
     * Rule (b) of the seed-load rule (spec §6.5): no pointer could be trusted, and a stored generation newer than the
     * seed, which re-verifies, was adopted instead: the load served it, published as [generationId], and only then
     * flipped the pointer's `live` to the generation file [name] (at [timestampMillis]) and wrote `updater.json`
     * ([written] at `sync()`'s re-check, else null). The seed was not installed and nothing was deleted.
     */
    class Adopted(
        val name: String,
        val timestampMillis: Long,
        override val storeFailures: Int,
        val generationId: String,
        override val written: UpdaterRecord? = null,
    ) : SeedLoad {
        override val warnings: List<RevoktWarning> get() = emptyList()

        override fun toString(): String = "Adopted($name at $timestampMillis)"
    }

    /**
     * The seed is live: published at [generationEpoch] as [generationId], pointed to, and `updater.json`
     * written with `seedInstalledAtMillis` and the watermark at `max(watermark, `[timestampMillis]`)` beside a loaded
     * generation, or at [timestampMillis] when none loaded (§7.1, as Firefox's floor after a dump import is the dump's
     * timestamp). A signed
     * timestamp ahead of the local clock installs like any other (§7.1: no rule on signed data reads local time).
     */
    class Installed(
        val name: String,
        val generationId: String,
        val generationEpoch: Long,
        val timestampMillis: Long,
        override val storeFailures: Int,
        override val written: UpdaterRecord? = null,
    ) : SeedLoad {
        override val warnings: List<RevoktWarning> get() = emptyList()

        override fun toString(): String = "Installed($generationId at epoch $generationEpoch)"
    }

    /**
     * A store read or write failed ([stopReason] `STORE_FAILED`), or the install failed once the generation was published
     * ([served]: handshakes read it, as [InstallResult.Failed] says). A store read that throws fails
     * the load before anything is written, so `updater.json` is never written from a record that was not read (#209).
     */
    class Failed(
        val stopReason: SyncStopReason,
        val detail: String,
        val cause: Throwable?,
        val served: Boolean,
        override val storeFailures: Int,
    ) : SeedLoad {
        override val warnings: List<RevoktWarning> get() = emptyList()

        override fun toString(): String = "Failed($stopReason: $detail, served=$served)"
    }
}

/**
 * The inputs of a [SeedLoader] beside its collaborators: the pinned content-signature root SPKI SHA-256s the x5u chain
 * must end in, and whether a fetching source is configured, which opens the §8 `STALE` gate at once when none is.
 */
internal class SeedPolicy(
    val pinnedRootSpkis: Set<ByteString>,
    val fetchingSource: Boolean,
)

/**
 * Reads, verifies and installs one part of the seed archive [source] opens, the part of [store]'s dataset (spec §6.5
 * "Seed archive", issue #138; onecrl.md §2 "The seed"): `CRLITE`, every seed's, or `ONECRL`, a `seedFormat` 2 seed's
 * `onecrl/` entries. Each part is loaded by its own loader under its own dataset's store, so a failure of one part is
 * `SEED_UNREADABLE` for that part's dataset alone; a fault of the archive or its header fails both, and is reported
 * once, by the `CRLITE` loader. Blocking: the loader runs it on its dispatcher, or the `start()` caller in the sole-seed
 * `ENFORCE` path (§4 S bullet), never two at once. Every throwable is caught, an `OutOfMemoryError` included.
 *
 * [channel] is the configured CRLite channel, `seed.json`'s to match ([store]'s own for `CRLITE`). [serve] is the
 * `ONECRL` part's Load steps 3 and 4 and what the snapshot publishes for it (its handler's, with its path evidence,
 * [installRecords]); null for `CRLITE`.
 */
@OptIn(dev.revokt.RevoktInternalApi::class)
@Suppress("LongParameterList") // A part's store, its engine side and, for ONECRL, the channel and the handler's serve.
internal class SeedLoader(
    private val source: SeedSource,
    private val store: StoreLayout,
    private val engine: RevocationEngine,
    private val snapshot: SnapshotRef,
    private val verifier: SignatureVerifier,
    private val policy: SeedPolicy,
    private val logger: RevoktLogger,
    channel: CrliteChannel? = null,
    private val serve: ((StoredGeneration, UpdaterRecord?) -> DatasetGeneration?)? = null,
    crliteStore: StoreLayout? = null,
    /** `close()`'s cancellation every [load] checks by default before each write (`resetStoredData()`'s OneCRL part). */
    private val cancelled: () -> Boolean = { false },
) {
    private val dataset: Dataset = store.dataset

    private val channel: CrliteChannel = channel ?: store.crliteChannel

    init {
        require(dataset == Dataset.CRLITE || dataset == Dataset.ONECRL) { "a seed carries no $dataset" }
        require((dataset == Dataset.ONECRL) == (serve != null)) { "serve is the ONECRL part's, and only its" }
    }

    /** Whether this loader reads the `ONECRL` part. */
    private val oneCrl: Boolean get() = dataset == Dataset.ONECRL

    /**
     * The header read alone (§5.1 `start()`): the archive's end record and central directory, `seed.json` and its checks,
     * then the fixed entries of its `seedFormat` ([SeedArchive.requireFixed]); nothing else is inflated. Null when the
     * header passes, after [passed] is given it, for the same attempt's [read] to continue from; otherwise the load's
     * end: [SeedLoad.Absent], [SeedLoad.Unreadable] or [SeedLoad.ChannelMismatch].
     */
    fun checkHeader(passed: (PassedHeader) -> Unit = {}): SeedLoad? = reader.header(passed)?.let(::ended)

    /** The read of this seed that both parts' loads share ([SeedReader]): one per logical seed load (onecrl.md §2). */
    private val reader: SeedReader =
        SeedReader(
            source,
            engine.formats,
            verifier,
            policy.pinnedRootSpkis,
            this.channel,
            store.maxChangesetRecords,
            blobs = crliteStore ?: store.takeIf { dataset == Dataset.CRLITE },
        )

    /**
     * One read of the seed ([SeedReader.read]), for one logical seed load: the archive opened and checked whole, each
     * part verified on its own. Pass the same read to each part's [load] so both read one archive. [from], a header
     * that passed, makes the read continue from that archive ([SeedReader.read]).
     */
    fun read(from: PassedHeader? = null): SeedRead = reader.read(from)

    /**
     * One load at [nowMillis] of this loader's part of [read], the read of the seed both parts of one logical load share
     * (steps 1 to 5 are the read's, [SeedReader]), in the order of #138 (spec §6.5, §7.2), of the `CRLITE` part; the
     * `ONECRL` part's are steps 1 to 4 over its own three entries, its schema, then steps 6 and 9 on its own store:
     * 1. The header ([checkHeader]): `seedFormat` (1 or 2), `engineFloor`, `dataset`, `filterFormat`, the fixed entries
     *    of that `seedFormat`, and `channel`.
     * 2. The fixed entries inflated under their caps; then **raw verification** before any JSON is decoded: `x5u.pem`
     *    read as PEM and validated to the pinned root ([validateX5uChain], every check but validity), and `signature`
     *    over `records.json`'s bytes unchanged ([ContentSignature.verifyRawPayload]).
     * 3. `records.json` decoded; it must be the canonical payload of its own records and `<ts>`, so what is decoded is
     *    what was signed; `<ts>` is the seed's timestamp for every rule below (never `seed.json`'s).
     * 4. The x5u validity periods at `<ts>` ([checkValidity]): an expired leaf loads.
     * 5. The schema check, then the channel's records and names ([placeFilters]: one full, distinct derived names),
     *    each placed record's signed size within `MAX_FILTER_BYTES`, and the `attachments/` entries exactly the placed
     *    records' filenames ([SeedArchive.attachments]), before any attachment is inflated.
     * 6. The store read (a throw is [SeedLoad.Failed], nothing written; a malformed `updater.json` reads as absent),
     *    then the seed-load rule ([decide]): (a) a trustworthy pointer whose `live` is not older skips the seed; (b)
     *    with none, the adopt scan adopts a newer stored generation that re-verifies, else the seed installs.
     * 7. Each attachment inflated under `min(signed size, MAX_FILTER_BYTES)`, checked against its signed size and
     *    SHA-256, and written as the sync writes it, as its blob (a stored one that re-hashes is reused).
     * 8. `index.bin` rebuilt ([buildIndex]) and byte-compared with the archive's; every placed filter's encoding listed
     *    by the engine, and `seed.json`'s `filterFormat` the full filter's decoded encoding.
     * 9. The install ([install]): `SIGNED`, `fromSeed`, [Freshness.SEED_SIGNED_TIME], the archive's `seedFormat`,
     *    generation id `"<ts>/<last placed record id>"`, `updater.json` with `seedInstalledAtMillis` = now and the
     *    watermark at `max(watermark, <ts>)`, or at `<ts>` when no generation loaded (§7.1). A seed load at `start()`
     *    never prunes and never deletes (§6.5).
     *
     * Any seed fault is [SeedLoad.Unreadable]; a failed `prepare` is too (§6.5: "the corresponding load
     * failure, `SEED_UNREADABLE` for the seed"). A read interrupted by the thread's interrupt (okio's `InterruptedIOException`) is `SEED_UNREADABLE` as
     * well, with the interrupt kept.
     *
     * [unloadable] names stored generation files the start task's recovery chain failed to load in full (spec §6.5:
     * rule (b) applies to "a `live` that does not load"): such a `live` is no trustworthy pointer, and the adopt scan
     * passes over them. Their failure is the chain's to count, not this load's. [excluded] names files the adopt scan
     * passes over without counting them (the generation already served, #336). [faults] is the start's one
     * set of the store faults already counted, by key (`current`, `updater.json`, a generation file or blob name),
     * shared across the start's passes: this load counts in [SeedLoad.storeFailures] only the faults it adds to it, so
     * the start's passes add up to each fault once. [cancelled] is the install's ([install]): read between `prepare` and
     * its publish, true ends the load as [SeedLoad.Failed], not served and not logged (spec §5.1 outcome (i)).
     *
     * [refused] collects each adopt candidate whose serve failed (the engine refused it, or a records-only handler did),
     * across the passes of one recovery attempt when the caller passes one set: none becomes a `previous` of an install
     * or a flip of that attempt, and the caller keeps them out of its chain's fallback; their files are kept.
     *
     * [sync] is the seed re-check of `sync()` with no fetching source (spec §4 `sync`): a completed attempt, so every
     * `updater.json` it writes records `datasetLastAttemptAtMillis` = now ([attempted]), and an install is pruned to as
     * a sync install is, when the pointer read `Found` before it with every generation it named passing Load's steps 1
     * and 2 ([InstallResult.Installed.prunable], spec §6.5 "Prune").
     */
    @Suppress("LongParameterList") // The start's passes share the fault set; the re-check adds its mode.
    fun load(
        nowMillis: Long,
        unloadable: Set<String> = emptySet(),
        excluded: Set<String> = emptySet(),
        faults: MutableSet<String> = HashSet(),
        cancelled: () -> Boolean = this.cancelled,
        sync: Boolean = false,
        read: SeedRead = read(),
        refused: MutableSet<String> = HashSet(),
    ): SeedLoad =
        Attempt(nowMillis, unloadable, excluded, faults, cancelled, sync, read, refused).run().also { load ->
            // A fatal cause any load of the read met is the logical load's: resetStoredData() reports it (#563 review).
            val cause = (load as? SeedLoad.Failed)?.cause ?: (load as? SeedLoad.Unreadable)?.cause
            if (cause != null && isFatal(cause)) (read as? SeedRead.Read)?.noteFatal(cause)
        }

    /** A [SeedRead.Ended] as this part's load ends: the whole seed's fault, reported by the `CRLITE` loader alone. */
    private fun ended(read: SeedRead.Ended): SeedLoad =
        when (read.kind) {
            SeedRead.Kind.ABSENT -> {
                SeedLoad.Absent()
            }

            SeedRead.Kind.CHANNEL_MISMATCH -> {
                // The CRLITE loader reports a mismatch, which start() throws; the ONECRL part is not loaded either.
                val warnings =
                    if (oneCrl) {
                        emptyList()
                    } else {
                        listOf(
                            warning(WarningCode.SEED_CHANNEL_MISMATCH, read.detail),
                        )
                    }
                SeedLoad.ChannelMismatch(checkNotNull(read.seedChannel), warnings)
            }

            SeedRead.Kind.UNREADABLE -> {
                unreadable(read.detail, read.cause, 0, part = false)
            }
        }

    /**
     * What the store holds for this dataset and channel when the load reads it: the [updater] record, the [pointer]
     * when it read, and its `live` generation through Load's steps 1 and 2 ([live]) when that read too, which makes the
     * pointer trustworthy (rule (a) of the seed-load rule, spec §6.5). [counted] names each generation file whose
     * failure this read counted, so the adopt scan does not count it again.
     */
    private class Stored(
        val updater: UpdaterRecord,
        val pointer: Pointer?,
        val live: StoredGeneration?,
        val counted: Set<String>,
    ) {
        val trusted: Boolean get() = live != null
    }

    /**
     * One load's state. A seed load deletes nothing before its install's flip (§6.5), so it has nothing to undo; only
     * the re-check's prune ([sync]) deletes, after it.
     */
    @OptIn(RevoktInternalApi::class)
    // [load]'s inputs, and one function per step of the load and the seed-load rule, for either part.
    @Suppress("LongParameterList", "TooManyFunctions")
    private inner class Attempt(
        private val now: Long,
        private val unloadable: Set<String>,
        private val excluded: Set<String>,
        private val faults: MutableSet<String>,
        private val cancelled: () -> Boolean,
        private val sync: Boolean,
        private val seed: SeedRead,
        private val refused: MutableSet<String>,
    ) {
        /**
         * The files the adopt scan passes over without counting them: [excluded], and at the re-check the generation the
         * snapshot serves, which a pointer that cannot be trusted is re-flipped to instead ([healed]), never re-served.
         */
        private val passedOver: Set<String> =
            if (sync) excluded + setOfNotNull(snapshot.servedFile(dataset)) else excluded

        /**
         * [record] as this load writes it: at the re-check, the attempt and the success recorded (spec §4 `sync`, §8,
         * §5.1's due-time gate; every write of the re-check ends `INSTALLED` or `UNCHANGED`), else unchanged.
         */
        private fun attempted(record: UpdaterRecord): UpdaterRecord =
            if (sync) record.copy(datasetLastAttemptAtMillis = now, datasetLastSuccessAtMillis = now) else record

        private var storeFailures = 0

        /**
         * Whether this load stops before its next commit point (an install's publish, an adoption's): `close()`'s
         * cancellation, or a fatal error the read has met, the start attempt's latch (#589 review).
         */
        private val stopped: () -> Boolean = { cancelled() || seed.fatalSeen() != null }

        /** Whether the current step reads or writes the store, so a throw there is a store failure. */
        private var inStore = false

        private var installing = false

        /** Whether this load counted a stored generation as rejected ([adoptable]), whose rotted blobs it then rewrites. */
        private var rejected = false

        /** The store faults counted so far, by key: this load's and the start's earlier passes' ([load]'s `faults`). */
        private val counted: MutableSet<String> get() = faults

        /** Counts the store fault [key] unless it is counted already; whether it was new. */
        private fun fault(key: String): Boolean = counted.add(key).also { if (it) storeFailures++ }

        @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable, an OutOfMemoryError too.
        fun run(): SeedLoad =
            try {
                steps()
            } catch (e: Escaped) {
                // The start attempt's latch: every later load, fallback and write of this read stops on it (#589).
                (seed as? SeedRead.Read)?.noteFatal((e.thrown as? StoreReadThrew)?.cause ?: e.thrown)
                throw e.thrown
            } catch (caught: Throwable) {
                // A store read a handler's callback made that threw is the store's, with its own cause (installRecords).
                val t = (caught as? StoreReadThrew)?.cause ?: caught
                restoreInterrupt(t)
                thrown(t)
            }

        /**
         * The load after [t] escaped a step: a seed fault is [SeedLoad.Unreadable]; any non-fatal throw while reading
         * or writing the store is [SeedLoad.Failed] at `STORE` with a store failure;
         * anything else is unreadable, with a store failure once the install began (§6.5: an `OutOfMemoryError` during an
         * install counts one). Nothing is deleted.
         */
        private fun thrown(t: Throwable): SeedLoad {
            // A write an admitting store refused once cancelled: no seed fault, no store failure.
            if (t is InstallCancelled) {
                return SeedLoad.Failed(
                    SyncStopReason.INTERNAL_ERROR,
                    "cancelled before a write",
                    t,
                    false,
                    storeFailures,
                )
            }
            val storeFault = inStore && t !is SeedFormatException && !isFatal(t)
            if (storeFault) {
                storeFailures++
                logger.safeLog(LogLevel.WARN, "${store.root}: the seed load failed at STORE", t)
                val detail = t.message ?: t.toString()
                return SeedLoad.Failed(SyncStopReason.STORE_FAILED, detail, t, false, storeFailures)
            }
            // An archive over its total cap is a source fault, not a store fault, so it is not counted (#138).
            val fatalInStore = inStore && isFatal(t)
            if (installing || fatalInStore) storeFailures++
            val detail = if (t is SeedFormatException) t.message.orEmpty() else "the load threw: $t"
            return unreadable(if (oneCrl) "the OneCRL part: $detail" else detail, t, storeFailures)
        }

        /** [block] as a store step: a throw from it is a store failure ([thrown]). */
        private inline fun <T> stored(block: () -> T): T {
            val before = inStore
            inStore = true
            val value = block()
            inStore = before
            return value
        }

        private fun steps(): SeedLoad {
            val read =
                when (seed) {
                    is SeedRead.Ended -> return ended(seed)
                    is SeedRead.Read -> seed
                }
            if (oneCrl) return oneCrlSteps(read)
            read.archiveFault?.let { return archiveFaulted(read, it) }
            val part =
                when (val crlite = read.crlite) {
                    is SeedRead.Part.Faulted -> return faulted(crlite)
                    is SeedRead.Part.Verified -> crlite.value
                }
            val signed = part.signed
            val stored = stored { read() }
            decide(stored, signed.timestamp, signed.path)?.let { return it }
            committing(stage = true)?.let { return it }
            staged(read)
            val bodies = Bodies()
            val byId = part.crlite.associateBy { it.id }
            val built =
                when (val build = buildIndex(part.records, channel) { bodies.read(byId.getValue(it.id)) }) {
                    is IndexBuild.Built -> build
                    is IndexBuild.Refused -> fail("index.bin cannot be rebuilt: $build")
                }
            if (!built.index.contentEquals(part.index)) fail("the shipped index.bin differs from the rebuilt one")
            bodies.unlisted(part.placed)?.let { fail("${it.record.id} is in an encoding the engine does not list") }
            val pending =
                PendingGeneration(
                    file(signed, read.seedFormat),
                    built.filters,
                    built.index,
                    bodies.format(part.placed, read.filterFormat),
                )
            // §7.1: a seed that installs because no generation loaded (no trustworthy pointer, nothing live in the
            // engine) sets the watermark to its <ts>, as the sync's install does; beside a loaded generation it keeps the
            // max.
            return installed(pending, stored.updater, noneLoaded = noneLoaded(stored))
        }

        /**
         * The `ONECRL` part (onecrl.md §2 "The seed"), verified and schema-checked by the read ([SeedReader]): the store
         * read and the seed-load rule ([decide]) on this dataset's store, then the records-only install
         * ([installedRecords]). No attachment, no `index.bin`. An archive fault the `CRLITE` part's load found since the
         * read fails it as the whole seed's.
         */
        private fun oneCrlSteps(read: SeedRead.Read): SeedLoad {
            // The whole archive's fault takes precedence over this part's own: it ends both parts as the seed's.
            read.archiveFault?.let { return archiveFaulted(read, it) }
            val signed =
                when (val part = read.oneCrl) {
                    null -> return SeedLoad.NoPart()
                    is SeedRead.Part.Faulted -> return faulted(part)
                    is SeedRead.Part.Verified -> part.value
                }
            val stored = stored { read() }
            decide(stored, signed.timestamp, signed.path)?.let { return it }
            committing()?.let { return it }
            return installedRecords(file(signed, read.seedFormat), stored.updater, noneLoaded(stored))
        }

        /**
         * The commit gate staged every attachment of [read]'s `CRLITE` part as its blob, verified; the install reads those,
         * never the archive. A staging write that failed is this install's store failure.
         */
        private fun staged(read: SeedRead.Read) {
            read.stagingFault?.let { stored { throw it } }
            if (!read.staged) stored { error("the commit gate staged no blob for this install") }
        }

        /**
         * Counts each stored blob [read]'s commit gate repaired (one that did not re-hash, rewritten with the bytes its name
         * promises), once, by its key: the repair leaves no later load a fault to find, so it is counted whether the
         * archive then passes or faults (#575). A blob of a generation this load counted as rejected is that fault (#235).
         */
        private fun countRepairs(read: SeedRead.Read) {
            if (!rejected) read.rewritten.forEach { fault(it.hex()) }
        }

        /**
         * The commit gate (verify all, then commit; onecrl.md §2): before this part's first write, the read's
         * [SeedRead.Read.commitGate] passes the archive whole, every attachment body checked against its signed record,
         * staging the `CRLITE` part's bodies when [stage] (its install). Null when it passed; otherwise the load ends as
         * the whole seed's fault, and neither part writes a generation file, `current` or `updater.json`. The blobs the
         * pass staged before the fault stay, each verified against its signed record (store.md, B176).
         */
        private fun committing(stage: Boolean = false): SeedLoad? {
            // A fatal error this read already met (the start attempt's latch) stops the load before its first write; the
            // start's boundary delivers that error (#589 review).
            seed.fatalSeen()?.let {
                return SeedLoad.Failed(
                    SyncStopReason.INTERNAL_ERROR,
                    "stopped by a fatal error",
                    it,
                    false,
                    storeFailures,
                )
            }
            // close()'s cancellation stops the load before its first write, as an install's does (spec §5.1 (i)).
            if (cancelled()) {
                return SeedLoad.Failed(
                    SyncStopReason.INTERNAL_ERROR,
                    "cancelled before a write",
                    InstallCancelled(),
                    false,
                    storeFailures,
                )
            }
            val read = seed as? SeedRead.Read ?: return null
            val fault = read.commitGate(stage)
            if (stage) countRepairs(read)
            if (fault == null) return null
            // A staging write that failed before the archive faulted is still this install's store failure (§6.5).
            if (stage && read.stagingFault != null) storeFailures++
            return archiveFaulted(read, fault)
        }

        /**
         * The archive's fault [detail], found after the read's own checks: `SEED_UNREADABLE` for both parts, reported once,
         * as the seed's (`CRLITE`), by whichever part meets it first.
         */
        private fun archiveFaulted(
            read: SeedRead.Read,
            detail: String,
        ): SeedLoad =
            unreadable(
                detail,
                read.fatal,
                storeFailures,
                dataset = Dataset.CRLITE,
                claimed = read.claimReport(),
                archive = true,
            )

        /** This part's own fault ([SeedRead.Part.Faulted]): `SEED_UNREADABLE` for its dataset alone. */
        private fun faulted(part: SeedRead.Part.Faulted): SeedLoad =
            unreadable(if (oneCrl) "the OneCRL part: ${part.detail}" else part.detail, part.cause, storeFailures)

        /** Whether no generation of this dataset loaded: no trustworthy pointer and none served (§7.1). */
        private fun noneLoaded(stored: Stored): Boolean =
            !stored.trusted && snapshot.snapshot.datasets[dataset]?.generationId == null

        /**
         * `updater.json`, the pointer, and each generation it names through Load's steps 1 and 2 (the decisions on #138
         * and the seed-load rule). A read that throws fails the load as a store failure, nothing written ([thrown]). Each
         * fault is counted here, once, where it is found, and the install is told so ([Publication.pointerCounted]): a
         * malformed `updater.json` (read as absent, §6.5; the install writes a fresh one), a malformed pointer, and each
         * pointed generation that does not read.
         */
        private fun read(): Stored {
            val updater =
                when (val read = store.updater(now)) {
                    StoreRead.Absent -> {
                        UpdaterRecord()
                    }

                    StoreRead.Malformed -> {
                        fault(UPDATER_KEY)
                        logger.safeLog(LogLevel.WARN, "${store.root}: updater.json is malformed; read as absent")
                        UpdaterRecord()
                    }

                    is StoreRead.Found -> {
                        // A dropped source entry was malformed alone; the rest, the watermark included, was read.
                        val dropped = read.value.storeFailures
                        if (dropped > 0 && counted.add(SOURCES_KEY)) storeFailures += dropped
                        read.value.record
                    }
                }
            val pointer =
                when (val read = store.pointer()) {
                    StoreRead.Absent -> {
                        return Stored(updater, null, null, counted)
                    }

                    StoreRead.Malformed -> {
                        fault(POINTER_KEY)
                        logger.safeLog(LogLevel.WARN, "${store.root}: the pointer is malformed")
                        return Stored(updater, null, null, counted)
                    }

                    is StoreRead.Found -> {
                        read.value
                    }
                }
            var live: StoredGeneration? = null
            // A live the chain could not load in full is no trustworthy pointer (rule (b)); its fault is the chain's.
            for (name in listOfNotNull(pointer.live, pointer.previous).filter { it !in unloadable }) {
                when (val read = store.stored(name)) {
                    is StoreRead.Found -> {
                        if (name == pointer.live) live = read.value
                    }

                    else -> {
                        fault(name)
                        logger.safeLog(
                            LogLevel.WARN,
                            "${store.root}: the pointed generation $name does not read ($read)",
                        )
                    }
                }
            }
            return Stored(updater, pointer, live, counted)
        }

        /**
         * The seed-load rule (spec §6.5), or null to install the seed. Every generation is Mozilla-signed (#218), so no
         * trust class is compared.
         * - (a) A trustworthy pointer: its `live` reads. The seed is [SeedLoad.Skipped] when that generation, or the one
         *   the snapshot serves, is not older than it; the loader loads it.
         * - (b) Anything else (no pointer, a malformed one, or a `live` that does not read): the adopt scan. Every
         *   generation file through Load's step 1 (one that fails counts a store failure); the candidates newer than the
         *   seed and not older than the generation served, newest first and ties by name, each through steps 2
         *   to 4 and the signature check ([adoptable]); the first that passes is served, and once the engine accepts it
         *   the load is [SeedLoad.Adopted]: the pointer flipped to it and `updater.json` written with the watermark raised
         *   to its `<ts>` ([adopt]). At `start()` one the engine refuses is passed over, nothing written. With none, a
         *   generation served that is newer than the seed is [SeedLoad.Skipped] (never rolled back);
         *   otherwise the seed installs.
         */
        private fun decide(
            stored: Stored,
            ts: Long,
            seed: X5uPath,
        ): SeedLoad? {
            val engineLive = servedTimestamp()
            if (stored.trusted) {
                val liveTs = checkNotNull(stored.live).timestampMillis
                val notOlder = listOfNotNull(engineLive, liveTs).maxOrNull()?.takeIf { it >= ts }
                return notOlder?.let { skipped(stored, ts, it) }
            }
            // Never adopt below the generation served: that would roll it back (#235's review).
            adoptScan(stored, maxOf(ts + 1, engineLive ?: Long.MIN_VALUE), seed)?.let { return it }
            // A served generation newer than the seed is kept; so is the previous the chain fell back to ([excluded])
            // when not older, as rule (a) keeps it (#336). An equal one otherwise is the seed's own, whose flip failed:
            // the seed installs again and heals the pointer.
            val kept = engineLive?.takeIf { it > ts || (passedOver.isNotEmpty() && it >= ts) } ?: return null
            if (sync) {
                committing()?.let { return it }
                healed(stored, ts, kept)?.let { return it }
                // An equal served generation that fails Load's steps 1 to 3: the seed installs over it, as the sync's
                // heal-install does (§6.5).
                if (kept == ts && excluded.isEmpty()) return null
            }
            return skipped(stored, ts, kept)
        }

        /**
         * Rule (b)'s adopt scan over the candidates at or above [floor] ([scan]): the first that re-verifies under the
         * seed's leaf [seed] ([adoptable]) and that the engine accepts is adopted ([adopt]); null when none is. At `start()`
         * a candidate the engine refuses is passed over with nothing written (#574).
         */
        private fun adoptScan(
            stored: Stored,
            floor: Long,
            seed: X5uPath,
        ): SeedLoad? {
            for ((name, file) in stored { scan(floor) }) {
                if (!stored { adoptable(name, file, seed) }) continue
                adopt(stored, name, file)?.let { return it }
            }
            return null
        }

        /**
         * Rule (b)'s adoption of the stored generation [name] ([file]), newer than the seed, once the commit gate passed,
         * in the install's order (spec §6.5) at `start()` and at the re-check alike: the generation served first ([served]:
         * Load, `prepare`, publish), and only then the pointer flipped to `{live: it, previous: per the
         * candidate rule, the generation served before first}` and `updater.json` written with the watermark raised to its
         * `<ts>`, at the re-check with the attempt too ([reflip]). Nothing is written before the engine accepts it, so a
         * refusal leaves the store as it read, whatever the load does next (#574).
         *
         * A serve that fails is one store failure. At the re-check it is [SeedLoad.Failed] (`ENGINE_FAILED` when the
         * engine refused it, else `STORE_FAILED`), so the next re-check runs rule (b) again; at `start()` it is null, and
         * the scan goes on to the next candidate and then the seed, as the recovery chain falls past a generation that
         * does not load, and the candidate joins [refused]. `close()`'s cancellation seen between `prepare` and the
         * publish ends the load as cancelled, nothing published or written; at `start()` a fatal error of the serve
         * leaves the load ([Escaped]), as it left the recovery chain.
         */
        @Suppress("TooGenericExceptionCaught") // A serve's fatal error at start() leaves the load (Escaped).
        private fun adopt(
            stored: Stored,
            name: String,
            file: GenerationFile,
        ): SeedLoad? {
            committing()?.let { return it }
            val before = snapshot.servedFile(dataset)
            val served =
                try {
                    stored { served(name, stored.updater) }
                } catch (t: Throwable) {
                    // At start() a fatal error of the serve (a store read's, or a records-only handler's, directly or as
                    // a StoreReadThrew's cause) leaves the load as the recovery chain's did, read unresolved (#574 review).
                    if (!sync && isFatal((t as? StoreReadThrew)?.cause ?: t)) throw Escaped(t)
                    throw t
                }
            if (served is StoredServe.Failed) {
                // close() between prepare and the publish: nothing published or written, and the scan stops (§5.1 (i)).
                if (served.cause is InstallCancelled) {
                    return SeedLoad.Failed(
                        SyncStopReason.INTERNAL_ERROR,
                        "cancelled before a write",
                        served.cause,
                        false,
                        storeFailures,
                    )
                }
                fault(name)
                // Never this start's `previous`, nor its chain's fallback; its file is kept (#574 review).
                refused += name
                // A fatal error of the engine ([serveStored] logged it) ends the load, at start() too: never a refusal
                // the scan goes on from.
                if (served.cause?.let(::isFatal) != true) {
                    logger.safeLog(LogLevel.WARN, "${store.root}: the adopted generation $name does not load: $served")
                    if (!sync) return null
                }
                val stopReason = if (served.cause != null) SyncStopReason.ENGINE_FAILED else SyncStopReason.STORE_FAILED
                return SeedLoad.Failed(
                    stopReason,
                    "the adopted $name does not load: $served",
                    served.cause,
                    false,
                    storeFailures,
                )
            }
            val id = (served as StoredServe.Served).generationId
            logger.safeLog(LogLevel.INFO, "${store.root}: adopted and served $id, newer than the seed")
            // The generation Load read for the serve; the flip reads its file again before either write (#589 review).
            val generation = served.generation
            val watermark = maxOf(stored.updater.watermarkMillis ?: Long.MIN_VALUE, file.lastModified)
            val updated = attempted(stored.updater.copy(watermarkMillis = watermark))
            return flipped(generation, updated, before, served = true) {
                SeedLoad.Adopted(name, file.lastModified, storeFailures, id, updated.takeIf { sync })
            }
        }

        /**
         * The stored generation [name] served, nothing written: `CRLITE`'s through [serveStored], which catches the
         * engine's throwables; a records-only part's through [publishStored] and the handler's [serve], whose non-fatal
         * throw is a failed load, as the recovery chain counts it. A store read that throws, the handler's included,
         * propagates.
         */
        @Suppress("TooGenericExceptionCaught") // store.md: any failure of a load is a failed load, counted once.
        private fun served(
            name: String,
            updater: UpdaterRecord,
        ): StoredServe {
            val serve =
                serve
                    ?: return serveStored(name, engine, store, snapshot, policy.fetchingSource, now, logger, stopped)
            return try {
                publishStored(name, store, snapshot, stopped) { serve(it, updater) }
            } catch (t: StoreReadThrew) {
                throw t
            } catch (t: Throwable) {
                restoreInterrupt(t)
                if (isFatal(t)) throw t
                StoredServe.Failed("loading $name threw: $t")
            }
        }

        /**
         * The signed `<ts>` of the generation of this dataset served, or null: a `LAST_VERIFIED_POLL`
         * generation's age is its last verified poll, so its signed `<ts>` is [DatasetGeneration.signedTimestampMillis].
         */
        private fun servedTimestamp(): Long? =
            snapshot.snapshot.datasets[dataset]
                ?.takeIf { it.generationId != null }
                ?.let { it.signedTimestampMillis ?: it.sourceTimestampMillis }

        /**
         * The re-check's pointer heal beside a pointer that cannot be trusted (spec §6.5, as the sync's re-flip): the
         * generation served, at [kept], not older than the seed at [ts], is what rule (b) would keep, so
         * `current` is re-flipped to it ([reflip]) with no `prepare`, and `updater.json` written with the attempt and the
         * watermark raised to its `<ts>`: [SeedLoad.Skipped], `UNCHANGED`. Null when nothing is served or the served file
         * fails Load's steps 1 to 3 (counted once).
         */
        private fun healed(
            stored: Stored,
            ts: Long,
            kept: Long,
        ): SeedLoad? {
            val served = snapshot.servedFile(dataset) ?: return null
            val generation = (stored { store.stored(served) } as? StoreRead.Found)?.value
            if (generation == null || !stored { store.blobsMatch(generation) }) {
                if (fault(served)) logger.safeLog(LogLevel.WARN, "${store.root}: the served $served does not re-read")
                return null
            }
            val watermark = maxOf(stored.updater.watermarkMillis ?: Long.MIN_VALUE, generation.timestampMillis)
            val updated = attempted(stored.updater.copy(watermarkMillis = watermark))
            return flipped(generation, updated, served, served = false) {
                SeedLoad.Skipped(ts, kept, storeFailures, updated.takeIf { sync })
            }
        }

        /**
         * The pointer flipped to [generation], the one served, and [updated] written ([reflip], the generation
         * served [before] the first `previous` candidate): [done] when it flips, else [SeedLoad.Failed] with the flip's
         * failure. A heal flip, never pruned after.
         */
        private inline fun flipped(
            generation: StoredGeneration,
            updated: UpdaterRecord,
            before: String?,
            served: Boolean,
            done: () -> SeedLoad,
        ): SeedLoad {
            val publication =
                Publication(false, null, true, now, true, counted + unloadable, excluded = refused)
            val result = stored { reflip(generation, store, snapshot, publication, updated, before) }
            storeFailures += result.storeFailures
            return when (result) {
                is InstallResult.Installed -> {
                    done()
                }

                is InstallResult.Failed -> {
                    SeedLoad.Failed(
                        result.stopReason,
                        "the flip failed: $result",
                        result.cause,
                        served,
                        storeFailures,
                    )
                }
            }
        }

        /**
         * The seed at [ts] skipped beside a generation at [kept], not older: nothing is written at `start()`; the
         * re-check ([sync]) writes the record read with its attempt recorded, and nothing else (spec §4 `sync`).
         */
        private fun skipped(
            stored: Stored,
            ts: Long,
            kept: Long,
        ): SeedLoad {
            if (sync) committing()?.let { return it }
            val written = if (sync) attempted(stored.updater).also { stored { store.writeUpdater(it, now) } } else null
            return SeedLoad.Skipped(ts, kept, storeFailures, written)
        }

        /**
         * The adopt scan's candidates (spec §6.5 rule (b)): every generation file through Load's step 1 whose `<ts>` is at
         * least [floor], newest first, ties broken by name. A file that fails step 1 counts one store failure, unless
         * [read] counted it already; a file below the floor is not counted.
         */
        private fun scan(floor: Long): List<Pair<String, GenerationFile>> {
            val found = ArrayList<Pair<String, GenerationFile>>()
            for (name in store.generationNames().sorted().filter { it !in unloadable && it !in passedOver }) {
                when (val read = store.readGeneration(name)) {
                    is StoreRead.Found -> {
                        if (read.value.lastModified >= floor) found += name to read.value
                    }

                    else -> {
                        if (fault(name)) {
                            logger.safeLog(LogLevel.WARN, "${store.root}: the generation file $name does not read")
                        }
                    }
                }
            }
            return found.sortedWith(compareByDescending<Pair<String, GenerationFile>> { it.second.lastModified })
        }

        /**
         * Whether the stored generation [name] ([file], through step 1) re-verifies for adoption: Load's steps 2 to 4
         * pass (its records place, every blob re-hashes, the index rebuilds) and, when its signer leaf is the [seed]'s
         * verified leaf, its signature verifies over the canonical serialisation of its records
         * ([ContentSignature.verifyRawPayload]); a generation signed by another leaf is trusted at the OS level (§6.5).
         * One that does not counts one store failure, once.
         */
        private fun adoptable(
            name: String,
            file: GenerationFile,
            seed: X5uPath,
        ): Boolean {
            val ok = reVerifies(name, file, seed)
            if (!ok) {
                rejected = true
                fault(name)
                logger.safeLog(LogLevel.WARN, "${store.root}: $name is newer than the seed but does not re-verify")
            }
            return ok
        }

        private fun reVerifies(
            name: String,
            file: GenerationFile,
            seed: X5uPath,
        ): Boolean {
            val generation = store.place(name, file) ?: return false
            // The whole of every filter decoded (§6.5): an adopt writes updater.json and flips the pointer before any
            // prepare, so a filter whose coverage reads and whose rest does not decode is never adopted. An ONECRL
            // generation has no filter: its Load steps 3 and 4 are void (store.md), and step 2 is its schema.
            if (!oneCrl) store.loadFiles(generation, read = FilterRead.WHOLE) ?: return false
            val seedLeaf =
                seed.links[0]
                    .der
                    .toByteString()
                    .sha256()
            if (file.signerLeafSha256 != seedLeaf) return true
            val text = file.signature.base64Url().trimEnd('=')
            return ContentSignature
                .verifyRawPayload(verifier, file.payload, text, ContentSignature.MODE, seed.leafSpki)
                .verified
        }

        /** The bodies of the seed's generation, each written as its blob as it is inflated. */
        private inner class Bodies {
            private val encodings = HashMap<String, Encoding?>()

            /** [r]'s body as written, re-hashed, for [buildIndex]; its encoding is noted. */
            fun read(r: CrliteRecord): ByteArray {
                val bytes =
                    stored { checkNotNull(store.readBlob(r.blob())) { "the blob of ${r.id} is gone" } }
                encodings[r.id] =
                    try {
                        ClubcardFilters.encodingOf(bytes)
                    } catch (ignored: ClubcardFormatException) {
                        null // buildIndex decodes every placed filter and refuses this one.
                    }
                return bytes
            }

            /** The first of [placed] whose encoding the engine does not list (§3.2, as the sync checks), or null. */
            fun unlisted(placed: List<PlacedFilter>): PlacedFilter? =
                placed.firstOrNull { checkNotNull(encodings[it.record.id]).toFilterFormat() !in engine.formats }

            /** The full's encoding, the generation's format, which `seed.json`'s [filterFormat] must name (§6.5). */
            fun format(
                placed: List<PlacedFilter>,
                filterFormat: FilterFormat,
            ): FilterFormat {
                val format = checkNotNull(encodings[placed.first { it.full }.record.id]).toFilterFormat()
                if (format != filterFormat) {
                    fail("filterFormat $filterFormat is not the full filter's encoding, $format")
                }
                return format
            }
        }

        /**
         * The seed part's generation file (spec §6.5): its verified records and `<ts>`, the signature that verified them
         * and its leaf's SHA-256, and the archive's [seedFormat]; [Freshness.SEED_SIGNED_TIME] for `CRLITE`, and for
         * `ONECRL` [Freshness.LAST_VERIFIED_POLL] with no channel (onecrl.md §2).
         */
        private fun file(
            verified: VerifiedPart,
            seedFormat: Int,
        ): GenerationFile {
            val raw =
                RawSignature.decode(verified.signature.decodeToString()) ?: fail("the signature is not raw r || s")
            val records = ContentSignature.payloadRecords(verified.records) ?: fail("records.json is not a payload")
            return GenerationFile(
                dataset = dataset,
                channel = channel.takeIf { !oneCrl },
                freshness = if (oneCrl) Freshness.LAST_VERIFIED_POLL else Freshness.SEED_SIGNED_TIME,
                seedFormat = seedFormat,
                signature = raw.toByteString(),
                signerLeafSha256 =
                    verified.path.links[0]
                        .der
                        .toByteString()
                        .sha256(),
                records = records,
                lastModified = verified.timestamp,
            )
        }

        /**
         * Step 9: [install] of [pending] over the [read] record; a seed load at `start()` never prunes, the re-check
         * ([sync]) prunes as a sync install does (§6.5). The watermark, written in the install's own `updater.json` write,
         * is [pending]'s `<ts>` when [noneLoaded], else the higher of it and the stored one.
         */
        private fun installed(
            pending: PendingGeneration,
            read: UpdaterRecord,
            noneLoaded: Boolean,
        ): SeedLoad {
            val ts = pending.file.lastModified
            val raised = maxOf(read.watermarkMillis ?: Long.MIN_VALUE, ts)
            val updated =
                attempted(
                    read.copy(
                        watermarkMillis = if (noneLoaded) ts else raised,
                        seedInstalledAtMillis = now,
                    ),
                )
            // §8: the gate opens once a sync attempt completes after the seed's install, or at once with no fetching source.
            val gateOpen = !policy.fetchingSource || (read.datasetLastAttemptAtMillis ?: Long.MIN_VALUE) >= now
            // Every generation file this load counted (a pointed one, an adopt candidate) is counted once (#335 review).
            val publication =
                Publication(
                    true,
                    checkNotNull(pending.file.seedFormat),
                    gateOpen,
                    now,
                    pointerCounted = true,
                    counted = counted + unloadable,
                    excluded = refused,
                )
            installing = true
            val others = (seed as? SeedRead.Read)?.stageOthers ?: { true }
            val result = install(pending, engine, store, snapshot, publication, updated, logger, stopped, others)
            return ended(result, ts, updated)
        }

        /**
         * The `ONECRL` part's install (onecrl.md §2): [installRecords] of [file] over the [read] record, with the watermark
         * as [installed] sets it, `seedInstalledAtMillis` = now, and `datasetVerifiedPollAtMillis` the part's signed
         * `<ts>` (a seed load is no poll, so the generation ages from that `<ts>` until a sync verifies, B151); published
         * through the handler's [serve]. Pruned after at the re-check only, as [installed].
         */
        private fun installedRecords(
            file: GenerationFile,
            read: UpdaterRecord,
            noneLoaded: Boolean,
        ): SeedLoad {
            val ts = file.lastModified
            val raised = maxOf(read.watermarkMillis ?: Long.MIN_VALUE, ts)
            val updated =
                attempted(
                    read.copy(
                        watermarkMillis = if (noneLoaded) ts else raised,
                        seedInstalledAtMillis = now,
                        datasetVerifiedPollAtMillis = ts,
                    ),
                )
            val gateOpen = !policy.fetchingSource || (read.datasetLastAttemptAtMillis ?: Long.MIN_VALUE) >= now
            val publication =
                Publication(
                    true,
                    file.seedFormat,
                    gateOpen,
                    now,
                    pointerCounted = true,
                    counted = counted + unloadable,
                    excluded = refused,
                )
            installing = true
            val serve = checkNotNull(serve)
            val result = installRecords(file, store, snapshot, publication, updated, logger) { serve(it, updated) }
            return ended(result, ts, updated)
        }

        /** How an install of the seed part at [ts] ([updated] written) ended, as a [SeedLoad]. */
        private fun ended(
            result: InstallResult,
            ts: Long,
            updated: UpdaterRecord,
        ): SeedLoad {
            storeFailures += result.storeFailures
            return when (result) {
                is InstallResult.Installed -> {
                    // Only over a pointer that read with every generation it named reading, never after a heal (§6.5).
                    if (sync && result.prunable) store.pruneAfter(result.name, logger) { storeFailures++ }
                    SeedLoad.Installed(
                        result.name,
                        result.generationId,
                        result.generationEpoch,
                        ts,
                        storeFailures,
                        updated.takeIf { sync },
                    )
                }

                is InstallResult.Failed -> {
                    val detail = "the install failed: $result"
                    // A cancelled install (spec §5.1 outcome (i)) is no seed fault: Failed, not served, not logged.
                    // Nor is a fatal error: it stays Failed with its cause, never an unreadable seed, so it stops
                    // resetStoredData()'s publish (#563 review). CRLite's up to and in prepare keeps store.md's reading.
                    val fatal = result.cause?.let(::isFatal) == true
                    val kept = result.cause is InstallCancelled || (fatal && (oneCrl || result.prepared))
                    if (!result.served && result.stopReason != SyncStopReason.STORE_FAILED && !kept) {
                        unreadable(detail, result.cause, storeFailures)
                    } else {
                        SeedLoad.Failed(
                            result.stopReason,
                            detail,
                            result.cause,
                            result.served,
                            storeFailures,
                        )
                    }
                }
            }
        }
    }

    /**
     * `SEED_UNREADABLE` for [detail]. A fault of the archive or its header, before [part] began, is the whole seed's: the
     * `CRLITE` loader logs and reports it, and the `ONECRL` loader, which meets the same fault, neither.
     */
    private fun unreadable(
        detail: String,
        cause: Throwable?,
        storeFailures: Int,
        part: Boolean = true,
        dataset: Dataset = this.dataset,
        claimed: Boolean? = null,
        archive: Boolean = !part,
    ): SeedLoad.Unreadable {
        // An archive fault is reported once per read, by whichever load claims it first, either dataset's ([claimed]).
        val reported = claimed ?: (!oneCrl || part)
        if (reported) {
            logger.safeLog(LogLevel.WARN, "${store.root}: the seed is unreadable: $detail", cause)
        }
        return SeedLoad.Unreadable(
            detail,
            cause,
            storeFailures,
            if (reported) listOf(warning(WarningCode.SEED_UNREADABLE, detail, dataset)) else emptyList(),
            archive,
        )
    }

    private fun warning(
        code: WarningCode,
        message: String,
        dataset: Dataset = this.dataset,
    ): RevoktWarning =
        RevoktWarning
            .Builder()
            .code(code)
            .dataset(dataset)
            .message("seed: $message")
            .build()

    companion object {
        /**
         * The `seedFormat` the writer writes by default: 1, which every supported minor reads (spec §6.5 "The published
         * format"). [buildIndex]'s output is frozen per format and the same in 1 and 2.
         */
        const val SEED_FORMAT: Long = 1

        /** The `seedFormat`s this engine reads: 1, and 2, which adds the `ONECRL` part (onecrl.md §2). */
        val SEED_FORMATS: LongRange = 1L..2L

        /** The level `engineFloor` is compared with: a seed whose floor is above it is `SEED_UNREADABLE` (§6.5). */
        const val ENGINE_LEVEL: Long = 1

        /** The cap on the `signature` entry, which §6.5 does not name: `seed.json`'s, far above any raw pair's text. */
        const val MAX_SIGNATURE_BYTES: Long = 64L shl 10
    }
}

private fun fail(message: String): Nothing = throw SeedFormatException(message)

/**
 * A throwable a load lets out ([thrown]) instead of ending as a [SeedLoad]: at `start()`, a fatal error of a rule (b)
 * adoption's serve, which the recovery chain rethrows as it did when it served the adoptee itself.
 */
private class Escaped(
    val thrown: Throwable,
) : RuntimeException(null, null, false, false)

/** A seed's `records.json` once [verifySignedRecords] verified it: its records, its signed `<ts>` and the x5u path. */
internal class SignedRecords(
    val records: List<JsonObject>,
    val timestamp: Long,
    val path: X5uPath,
)

/**
 * Steps 2 to 4 of [SeedLoader.load], over a seed's raw entries: [x5uPem] read as PEM and validated to [pins]
 * ([validateX5uChain], every check but validity); [signature] over [recordsJson]'s bytes unchanged
 * ([ContentSignature.verifyRawPayload]); `records.json` decoded, which must be the canonical payload of its own records
 * and `<ts>`; then the x5u validity periods at that `<ts>` ([checkValidity]). Nothing here depends on the seed format:
 * it is what Firefox re-verifies of its local data (`RemoteSettingsClient`'s `validateCollectionSignature`), and the
 * weekly job's floor check runs it alone ([verifySeedSignature]). Every failure is a [SeedFormatException].
 */
internal fun verifySignedRecords(
    recordsJson: ByteArray,
    signature: ByteArray,
    x5uPem: ByteArray,
    pins: Set<ByteString>,
    verifier: SignatureVerifier,
): SignedRecords {
    val ders =
        when (val pem = X5uPem.read(x5uPem, RevoktLimits.MAX_X5U_BYTES)) {
            is X5uPemRead.Certificates -> pem.ders
            is X5uPemRead.Failed -> fail("x5u.pem is not a PEM chain: ${pem.reason}")
        }
    val path =
        when (val chain = validateX5uChain(ders, pins, verifier)) {
            is X5uChainResult.Valid -> chain.path
            is X5uChainResult.Failed -> fail("the x5u chain fails: $chain")
        }
    val checked =
        ContentSignature.verifyRawPayload(
            verifier,
            recordsJson,
            signature.decodeToString(),
            ContentSignature.MODE,
            path.leafSpki,
        )
    if (!checked.verified) fail("the signature over records.json does not verify: $checked")
    val (records, ts) = decodeSigned(recordsJson)
    when (val validity = checkValidity(path, ts)) {
        is X5uValidity.Valid -> Unit
        is X5uValidity.ClockSkew -> fail("x5u link ${validity.certIndex} is outside its validity at $ts")
    }
    return SignedRecords(records, ts, path)
}

/** The latest `<ts>` a seed's `records.json` may hold: 13 digits, the width every millisecond timestamp has had since 2001. */
private const val MAX_TIMESTAMP = 9_999_999_999_999L

/** The start's fault keys ([SeedLoader.load]'s `faults`) of a malformed pointer, `updater.json`, and its sources. */
private const val POINTER_KEY = "current"
private const val UPDATER_KEY = "updater.json"
private const val SOURCES_KEY = "updater.json sources"

/** The records and `<ts>` of the verified [bytes], which must be the canonical payload of both. */
private fun decodeSigned(bytes: ByteArray): Pair<List<JsonObject>, Long> {
    val root =
        try {
            Json.parse(bytes, RevoktLimits.MAX_JSON_BYTES)
        } catch (e: JsonParseException) {
            fail("records.json is not JSON: ${e.message}")
        }
    val data = ((root as? JsonObject)?.get("data") as? JsonArray) ?: fail("records.json has no data array")
    val records =
        data.items.map {
            it as? JsonObject
                ?: fail("records.json holds a record that is not an object")
        }
    val ts =
        ((root["last_modified"] as? JsonString)?.value?.toLongOrNull())?.takeIf { it in 0..MAX_TIMESTAMP }
            ?: fail("records.json's last_modified is not a 13-digit timestamp")
    val canonical = ContentSignature.recordsJson(records, ts)
    if (canonical == null || !canonical.contentEquals(bytes)) fail("records.json is not the canonical payload")
    return records to ts
}
