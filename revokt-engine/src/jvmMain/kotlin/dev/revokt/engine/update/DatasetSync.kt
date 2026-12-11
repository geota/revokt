// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 resolves types with a Kotlin 2.0 compiler that cannot read the 2.4 stdlib's metadata, so it reports the code
// after an inline lambda's non-local return or `Nothing` call as unreachable; kotlinc's own unreachable-code check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.FilterFormat
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.MozillaRemoteSettings
import dev.revokt.RevocationEngine
import dev.revokt.RevoktLimits
import dev.revokt.RevoktLogger
import dev.revokt.RevoktWarning
import dev.revokt.SignatureVerifier
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.WarningCode
import dev.revokt.clubcard.RevoktInternalApi
import dev.revokt.clubcard.api.ClubcardFilters
import dev.revokt.clubcard.api.ClubcardFormatException
import dev.revokt.clubcard.port.Encoding
import dev.revokt.engine.fetch.ChangesetVerification
import dev.revokt.engine.fetch.ChangesetVerifier
import dev.revokt.engine.fetch.ClientResult
import dev.revokt.engine.fetch.CrliteRecord
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.fetch.resets
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.engine.store.BlobState
import dev.revokt.engine.store.BlobWrite
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.verify.ContentSignature
import dev.revokt.engine.verify.RawSignature
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * One sync's [result], what it added to `storeFailures` (spec §6.5), for the loader to count, and the `CRLITE`
 * `updater.json` record it wrote ([updater]; null when it wrote none: its read or its write threw), which the schedule
 * reads the source's `backoffUntilMillis` and the seed `STALE` gate from (#147), so it never reads the store again.
 */
internal class SyncRun(
    val result: SyncResult,
    val storeFailures: Int,
    val updater: UpdaterRecord? = null,
) {
    override fun toString(): String = "SyncRun($result, storeFailures=$storeFailures, updater=$updater)"
}

/**
 * One dataset's part of a sync ([DatasetSync.sync]): its own [result], what it added to `storeFailures`, the
 * `updater.json` record it ends with ([record]; a dataset whose read threw runs no sync and writes nothing), whether the
 * install already wrote it ([written]), and the longest server wait its responses carried ([serverBackoffMillis]). The
 * source loop ([RemoteSettingsSync]) writes [record], with the source's one backoff and failure count, unless [written]
 * and unchanged.
 */
internal class DatasetRun(
    val result: SyncResult,
    val storeFailures: Int,
    val record: UpdaterRecord,
    val written: Boolean,
    val serverBackoffMillis: Long?,
) {
    override fun toString(): String = "DatasetRun($result, storeFailures=$storeFailures, record=$record)"
}

/**
 * One dataset of a Remote Settings source, the per-dataset handler of spec §7.1 "Datasets in one sync": the source loop
 * ([RemoteSettingsSync]) reads `monitor/changes` once and runs [sync] for each dataset in turn, each with its own
 * `updater.json`, watermark, cursor and `lastVerified*` under [store]. What every dataset shares (the changeset, `_since`,
 * verification, the rollback guard, the re-flip, the end) is here; what differs (the schema, the generation and its
 * install) is the subclass's [Attempt.checked]. [CrliteDatasetSync] is the first.
 *
 * [client] is the source's client for this dataset, [store] the dataset and channel's layout over the store, and
 * [snapshot] the published snapshot this sync reads the live generation from and publishes to. No step reads a policy
 * value: the sync rules compare signed timestamps only (§7.1).
 */
@OptIn(dev.revokt.RevoktInternalApi::class)
internal abstract class DatasetSync(
    val client: RemoteSettingsClient,
    val store: StoreLayout,
    protected val snapshot: SnapshotRef,
    protected val logger: RevoktLogger,
) {
    val dataset: Dataset get() = store.dataset

    /**
     * What a generation this dataset installs from a sync measures its age from (§7.2): `RECORD_LAST_MODIFIED`, or
     * `LAST_VERIFIED_POLL`, which never sends `If-None-Match`, since a 304 verifies nothing, and writes
     * `datasetVerifiedPollAtMillis` at every install and every `UNCHANGED` (intermediates.md "Freshness").
     */
    abstract val freshness: Freshness

    init {
        requireNotNull(
            client.source.collection(store.dataset),
        ) { "${client.source.sourceId} has no ${store.dataset} collection" }
    }

    /**
     * This dataset's part of a sync at [now], the loader's one clock read for it, from its `updater.json` as the loop
     * read it ([loaded]) and its collection's `_expected` from `monitor/changes` ([expected]), in the order of #137 and
     * #141 (spec §5.1, §6.3, §6.5, §7.1, §7.2); the source's backoff and `monitor/changes` are the loop's:
     * 2. Fetch the collection's changeset at its `_expected`: from the served generation's
     *    own `<ts>` (`_since=<ts>`) when its file loads (spec §6.5 Load), that `<ts>` is the live generation's and the
     *    pointer names it, else the whole collection; `If-None-Match: "<ts>"` goes beside it only while `updater.json`
     *    is not behind `<ts>`, so a 304, which is `UNCHANGED`, never stands in for the repair (§7.1), and never for a
     *    `LAST_VERIFIED_POLL` dataset.
     * 3. Verify it ([ChangesetVerifier]) over the stored records with its changes merged, tombstones first
     *    ([ContentSignature.merge]); everything after reads only the verified records and `<ts>`
     *    ([ChangesetVerification.Verified]), never the changeset's `changes`. A `_since` changeset whose changes do not
     *    merge, or whose signature fails as Firefox's `InvalidSignatureError` does ([SyncFailure.resets]), is
     *    fetched once more as the whole collection, which must verify (§7.1 "reset-and-retry once"); any other failure
     *    ends the sync.
     * 4. to 9. [Attempt.checked]: the schema, the generation, the rollback guard before any body ([decide]: `UNCHANGED`,
     *    `SKIPPED` (`ROLLBACK_REFUSED`), or on), and the install in §6.5's order, which writes `updater.json` after the
     *    pointer flip; on success the store is pruned ([pruneAfter]) when the pointer read `Found` before the install with
     *    every generation it named reading, which a flip that healed a malformed pointer never does (#256).
     *
     * Every outcome but `INSTALLED` leaves `updater.json` to the loop ([UpdaterTransitions.after], [DatasetRun.record]),
     * and none deletes anything:
     * a failed install's blobs and generation file are reused by the next attempt. The cursor, `lastVerified*` and the
     * watermark advance only through an install, or through a repair at the live generation's `<ts>`: the re-flip, the
     * heal-install, or an `UNCHANGED` whose `updater.json` was behind it (spec §6.5). Every throwable is
     * caught, an `OutOfMemoryError` included: `STORE_FAILED` for a non-fatal one in a store access, else
     * `INTERNAL_ERROR` (§6.5: "every loader task catches `Throwable`"). A body, record count or response above half its
     * `RevoktLimits` constant is a `CAP_NEAR_LIMIT` warning on whatever result the sync ends with (§4), and the sync
     * goes on.
     *
     * `UNCHANGED`-by-timestamp against a generation the snapshot holds live but the pointer does not name as `live` (an
     * install whose flip or `updater.json` failed after `activate`, #184, or a pointer that does not read) is not the
     * end: spec §6.5's re-flip points `current` at the served file, once it and its blobs pass Load's steps 1 to 3, and
     * writes `updater.json` as the install of that `<ts>` would, with no fetch, no `prepare` and no prune ([reflip]).
     * When the served file does not pass, the heal-install installs the collection as served, every stored blob that
     * re-hashes reused. Both are store repairs: the sync stays `UNCHANGED`, as the served generation does not change,
     * and neither is pruned after (#137's notes from #184 and #190).
     */
    fun sync(
        now: Long,
        loaded: LoadedUpdater,
        expected: ClientResult<Long>,
        shared: SourceSync,
    ): DatasetRun = attempt(now, loaded, shared).run(expected)

    /**
     * Whether this dataset's start-time store read threw and has not resolved since: no sync of it runs until a re-read
     * resolves (spec §7.1: "no sync runs after a stored-generation read that threw until that read resolves"), and the
     * source loop re-reads first ([recover]). Only the loader reads and writes it.
     */
    var unresolved: Boolean = store.dataset != Dataset.CRLITE
        private set

    /**
     * Whether the start task's store step (or a re-read) served no `live` generation of this dataset: it fell to
     * `previous`, or served nothing. The due-time gate keeps every trigger due while it is set (spec §5.1), and the first
     * sync that writes this dataset's `datasetLastSuccessAtMillis` clears it ([noteSuccess]). Never set for `CRLITE`,
     * whose gate is the runtime's.
     */
    var servedNoLive: Boolean = store.dataset != Dataset.CRLITE
        private set

    /** The candidates whose failure a run of [recover] counted since the dataset last resolved: each counted once. */
    private val countedFailures = HashSet<String>()

    /**
     * The start task's store step for a dataset other than `CRLITE`, whose chain is the runtime's (spec §5.1 "one loader
     * task", §6.5 crash recovery): the pointer's `live`, then its `previous`, each through Load's steps 1 and 2
     * ([StoreLayout.stored], the dataset's own checks being [StoreLayout.places]) and its steps 3 and 4 ([serve]); the
     * first that loads is published. A malformed pointer and each candidate that does not load (a callback that throws
     * included, as store.md's "any failure is a failed load") count a store failure once until the dataset resolves,
     * returned. A store read that throws, here or through [storeRead] in a callback, leaves the dataset [unresolved] and
     * serves nothing. A fatal error propagates.
     */
    @Suppress("TooGenericExceptionCaught") // A store read that throws is no empty store (§7.1): it stays unresolved.
    fun recover(nowMillis: Long): Int {
        require(dataset != Dataset.CRLITE) { "CRLite's start chain is the runtime's" }
        var failures = 0

        fun failed(name: String) {
            if (countedFailures.add(name)) failures++
        }
        // Unresolved until the chain settles: a throw, a fatal one included, leaves it so for the next sync to re-read.
        unresolved = true
        try {
            servedNoLive = true
            val pointer =
                when (val read = store.pointer()) {
                    is StoreRead.Found -> read.value
                    StoreRead.Absent -> null
                    StoreRead.Malformed -> null.also { failed(POINTER) }
                }
            val updater = pointer?.let { (store.updater(nowMillis) as? StoreRead.Found)?.value?.record }
            val candidates = listOfNotNull(pointer?.live, pointer?.previous)
            servedNoLive = served(candidates, updater, ::failed) != 0
            countedFailures.clear()
            unresolved = false
        } catch (t: Throwable) {
            restoreInterrupt(t)
            val cause = (t as? StoreReadThrew)?.cause ?: t
            if (isFatal(cause)) throw cause
            unresolved = true
            logger.safeLog(LogLevel.WARN, "${store.root}: a store read of the recovery chain threw", cause)
        }
        return failures
    }

    /**
     * Serves the first of [candidates] (the pointer's `live`, then `previous`) that loads, publishing it; [failed] for
     * each that does not. Returns its index, -1 when none loads.
     */
    private fun served(
        candidates: List<String>,
        updater: UpdaterRecord?,
        failed: (String) -> Unit,
    ): Int {
        val index =
            candidates.indices.firstOrNull { i ->
                val name = candidates[i]
                val file = (store.readGeneration(name) as? StoreRead.Found)?.value
                val generation = file?.let { loaded(name, it, updater, live = i == 0) }
                if (generation == null) {
                    failed(name)
                    logger.safeLog(LogLevel.WARN, "${store.root}: the stored generation $name does not load")
                } else {
                    val current = snapshot.snapshot
                    val datasets = current.datasets + (dataset to generation)
                    snapshot.publish(
                        GenerationSnapshot(current.generationEpoch + 1, datasets, current.coverageEndMillis),
                    )
                    logger.safeLog(
                        LogLevel.INFO,
                        "${store.root}: loaded the stored generation ${generation.generationId}",
                    )
                }
                generation != null
            }
        return index ?: -1
    }

    /**
     * Load's steps 2 to 4 for the generation file [file] read as [name] ([StoreLayout.place], then [serve]); null when it
     * does not load, a callback's non-fatal throw included. A store read a callback made through [storeRead] that threw
     * propagates, to leave the dataset unresolved.
     */
    @Suppress("TooGenericExceptionCaught") // store.md: any failure of a load is a failed load, counted once.
    private fun loaded(
        name: String,
        file: GenerationFile,
        updater: UpdaterRecord?,
        live: Boolean,
    ): DatasetGeneration? =
        try {
            store.place(name, file)?.let { serve(it, updater, live) }
        } catch (t: StoreReadThrew) {
            throw t
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t)) throw t
            logger.safeLog(LogLevel.WARN, "${store.root}: loading the stored generation $name threw", t)
            null
        }

    /**
     * Runs [block], a store read a Load callback ([serve], [evidence]) makes: one that throws leaves the dataset
     * unresolved, as a store read of the chain does, instead of failing the candidate's load.
     */
    @Suppress("TooGenericExceptionCaught") // Every throwable of a store read is the store's.
    protected fun <T> storeRead(block: () -> T): T =
        try {
            block()
        } catch (t: Throwable) {
            throw StoreReadThrew(t)
        }

    /** Forgets a start-time read that threw: `resetState()` deleted the store, so there is nothing left to re-read. */
    fun resolved() {
        unresolved = false
        countedFailures.clear()
    }

    /** A sync wrote this dataset's `datasetLastSuccessAtMillis` at [nowMillis] in [written]: the gate may skip again. */
    fun noteSuccess(
        nowMillis: Long,
        written: UpdaterRecord,
    ) {
        if (written.datasetLastSuccessAtMillis == nowMillis) servedNoLive = false
    }

    /**
     * Load's steps 3 and 4 for [stored], a generation of this dataset that passed steps 1 and 2, and what the snapshot
     * publishes for it, or null when it does not load: the handler's callback that builds the dataset's in-memory set
     * (onecrl.md §2, intermediates.md "The preload set"). [updater] is the dataset's `updater.json` as it read, null when
     * it did not; [live] when [stored] is the pointer's `live`, which the dataset's last verified poll verified. By
     * default the generation is its records: published under its id, its signed `<ts>`, and for a `LAST_VERIFIED_POLL`
     * file the time of its last verified poll as its age (`datasetVerifiedPollAtMillis`, only for the `live`; else, and
     * when it is absent, the configured source's `lastVerifiedLastModified` is not its signed `<ts>` or that source's
     * `lastVerifiedAtMillis` is not the poll time, the signed `<ts>`, so a lost poll time, a poll of another generation or
     * source, or a fallback never makes data look fresher, B169), with the
     * [evidence] an L1/L2 dataset carries and the [preload] set an `INTERMEDIATES` one is. A store read here goes through
     * [storeRead].
     */
    open fun serve(
        stored: StoredGeneration,
        updater: UpdaterRecord?,
        live: Boolean = true,
    ): DatasetGeneration? {
        val file = stored.file
        val evidence = evidence(stored)
        if (evidence == null && dataset in PATH_LAYER_RULES) return null
        val preload = preload(stored)
        if (preload == null && dataset == Dataset.INTERMEDIATES) return null
        val polled = file.freshness == Freshness.LAST_VERIFIED_POLL
        val fromSeed = file.seedFormat != null
        val attempt = updater?.datasetLastAttemptAtMillis ?: Long.MIN_VALUE
        // The verified poll is this generation's only when it is the pointer's live, the configured source's cursor is
        // its signed <ts>, and that source's lastVerifiedAtMillis is the poll time, which every verified poll stamps in
        // the same write (B169): a lost updater.json write, another source's poll, a cursor written without a fresh poll
        // or any other candidate ages from the signed <ts>.
        val entry = updater?.sources?.get(client.source.sourceId)
        val polledAt =
            updater?.datasetVerifiedPollAtMillis?.takeIf {
                live && entry?.lastVerifiedLastModified == file.lastModified && entry.lastVerifiedAtMillis == it
            }
        val age = if (polled) polledAt ?: file.lastModified else file.lastModified
        return DatasetGeneration(
            generationId = stored.generationId,
            freshness = file.freshness,
            fromSeed = fromSeed,
            sourceTimestampMillis = age,
            seedFormat = file.seedFormat,
            pending = false,
            staleGateOpen = !fromSeed || attempt >= (updater?.seedInstalledAtMillis ?: Long.MAX_VALUE),
            generationFile = stored.name,
            signedTimestampMillis = file.lastModified.takeIf { polled },
            pathEvidence = evidence,
            preload = preload,
        )
    }

    /**
     * An L1/L2 dataset's [PathEvidence] over [stored] (onecrl.md §4), the handler's callback that builds the set the
     * path layer tests; null for any other dataset. An L1/L2 generation without one does not load (fail closed: it
     * would test nothing).
     */
    protected open fun evidence(stored: StoredGeneration): PathEvidence? = null

    /**
     * An `INTERMEDIATES` generation's [PreloadSet] over [stored] (intermediates.md "The generation": Load's steps 3 and
     * 4), the handler's callback; null for any other dataset. An `INTERMEDIATES` generation without one does not load.
     */
    protected open fun preload(stored: StoredGeneration): PreloadSet? = null

    /** One attempt of this dataset at [now], of the subclass's kind. */
    protected abstract fun attempt(
        now: Long,
        loaded: LoadedUpdater,
        shared: SourceSync,
    ): Attempt

    /** What fetching one changeset gave: its verified records, a failure to verify, or the end of the sync. */
    protected sealed interface Fetched {
        class Verified(
            val verified: ChangesetVerification.Verified,
        ) : Fetched

        class Unverified(
            val failure: ChangesetVerification.Failed,
        ) : Fetched

        /** A `_since` changeset whose changes do not merge with the stored records ([ContentSignature.merge] is null). */
        object Unmergeable : Fetched

        class Ended(
            val result: SyncResult,
        ) : Fetched
    }

    /**
     * One dataset's sync state: what it read, what it fetched and the record the failure path leaves. [shared] is what
     * the datasets of one sync share: one x5u result per URL and one attachment base (§7.1).
     */
    @OptIn(RevoktInternalApi::class)
    protected abstract inner class Attempt(
        protected val now: Long,
        loaded: LoadedUpdater,
        private val shared: SourceSync,
    ) {
        protected val source: MozillaRemoteSettings = client.source

        /** Whether a throw now is in a store access, `STORE_FAILED` unless fatal ([thrown]); else `INTERNAL_ERROR`. */
        protected var storing: Boolean = true

        /** The `updater.json` the loop read for this dataset (a read that threw runs no attempt, #209). */
        protected val record: UpdaterRecord = loaded.record
        protected var storeFailures: Int = loaded.storeFailures
        private var backoff: Long? = null
        private var lastStatus: Int? = null

        protected val reads: Reads = Reads()
        protected val gates: Gates = Gates()

        /** Set once the first body fetch starts: from there on the sync is an *install* (§6.5's order). */
        protected var installing: Boolean = false

        /** The result once the install activated, flipped and wrote `updater.json`: nothing after may undo it. */
        private var done: SyncResult? = null

        /** The `updater.json` record this sync ends with ([DatasetRun.record]); [wrote] when the install wrote it. */
        private var next: UpdaterRecord? = null
        private var wrote = false

        @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable, an OutOfMemoryError too.
        fun run(expected: ClientResult<Long>): DatasetRun {
            val result =
                try {
                    steps(expected)
                } catch (t: Throwable) {
                    restoreInterrupt(t)
                    thrown(t)
                }
            // Every end sets it: the install's flip, or end() on every other path, thrown()'s included.
            return DatasetRun(result, storeFailures, checkNotNull(next) { "the sync ended" }, wrote, backoff)
        }

        /**
         * Steps 4 to 9 over the [verified] changeset: the dataset's schema, its generation, the rollback guard ([decide])
         * and the install ([installed]); the sync's result.
         */
        protected abstract fun checked(verified: ChangesetVerification.Verified): SyncResult

        /**
         * The sync after [t] escaped a step. Once the install has flipped ([done]) it stays `INSTALLED` and its
         * `updater.json` stands: the throw is a store failure. Otherwise, as in [install]: a non-fatal throw in a store
         * access is `STORE_FAILED`, anything else `INTERNAL_ERROR`; either counts a store failure from the first body
         * fetch on (§6.5: "an `OutOfMemoryError` during an install is `SyncOutcome.FAILED` for that sync,
         * `storeFailures++`").
         */
        private fun thrown(t: Throwable): SyncResult {
            done?.let {
                storeFailures++
                logger.safeLog(LogLevel.WARN, "${source.sourceId} ${store.root}: threw after the install", t)
                return it
            }
            val storeFailure = storing && !isFatal(t)
            if (storeFailure || installing) storeFailures++
            val failure = if (storeFailure) SyncFailure.STORE_FAILED else SyncFailure.INTERNAL_ERROR
            return end(Ended(failure, "the sync threw", cause = t))
        }

        /**
         * [access] as a store access, so a store that throws is `STORE_FAILED` ([thrown]); [storing] is restored after
         * it returns, never on a throw.
         */
        protected inline fun <T> stored(access: () -> T): T {
            val before = storing
            storing = true
            val value = access()
            storing = before
            return value
        }

        private fun steps(listed: ClientResult<Long>): SyncResult {
            val base = stored { reads.deltaBase() }
            storing = false
            val expected = ok(listed) { return it }
            // _since is the served file's own <ts>, from the same read as the merge base, as Firefox's `_since` is its
            // local data's own timestamp (§7.1): never the updater.json cursor, so after a fallback (the seed, or
            // `previous`, live while the cursor names a newer generation) a 304 speaks for the generation served. It is
            // sent only while that <ts> is the live generation's and the pointer names the file: beside a pointer that
            // does not (a flip that failed or a malformed pointer) the whole collection is fetched, and its UNCHANGED
            // re-flips or heal-installs. The whole collection merges over nothing (#236).
            val since = base?.lastModified?.takeIf { it == reads.liveTimestamp() && reads.pointed() }
            val merged = if (since != null) base.records else emptyList()
            // If-None-Match only while updater.json is not behind: behind it, the changeset since <ts> verifies and the
            // UNCHANGED writes the repair (§6.5), which an unsigned 304 must never stand in for; and never for a
            // LAST_VERIFIED_POLL dataset, whose every poll must verify (§7.1 "Datasets in one sync").
            val conditional = since != null && !reads.behind(since) && freshness != Freshness.LAST_VERIFIED_POLL
            val verified =
                when (val fetched = Changesets().verified(expected, since, conditional, merged)) {
                    is Fetched.Verified -> fetched.verified
                    is Fetched.Unverified -> return unverified(fetched.failure)
                    is Fetched.Ended -> return fetched.result
                    Fetched.Unmergeable -> error("only a _since changeset is unmergeable, and it is fetched again")
                }
            return checked(verified)
        }

        /** The changeset fetches of one sync, which share one [ChangesetVerifier] (§7.1: one x5u fetch per URL per sync). */
        private inner class Changesets {
            /**
             * The changeset at [expected], verified: from [since] over [base] (the served generation's records) when
             * [since] is set, with `If-None-Match` when [conditional], and the whole collection when it is null. A
             * `_since` changeset is fetched once more as the whole collection, never conditional, when its changes do not
             * merge with [base] or its signature fails with a failure that [SignatureFailure.resets] (§7.1, Firefox's
             * retry of an `InvalidSignatureError`); never on an x5u failure, which the shared [ChangesetVerifier] would
             * reuse (one x5u result per URL per sync, §7.1).
             */
            fun verified(
                expected: Long,
                since: Long?,
                conditional: Boolean,
                base: List<JsonObject>,
            ): Fetched {
                val signatures = shared.signatures
                val first = changeset(signatures, expected, since, conditional, base)
                val why =
                    when {
                        since == null -> {
                            return first
                        }

                        first == Fetched.Unmergeable -> {
                            "its changes do not merge with the stored records"
                        }

                        first is Fetched.Unverified && first.failure.failure.resets -> {
                            // Only an x5u fetch failure carries an HTTP status, and it never resets.
                            backoff(first.failure.backoffMillis)
                            "it did not verify (${first.failure})"
                        }

                        else -> {
                            return first
                        }
                    }
                logger.safeLog(
                    LogLevel.WARN,
                    "${source.sourceId} ${store.root}: the changeset since $since: $why; fetching the whole collection",
                )
                return changeset(signatures, expected, null, conditional = false, base = emptyList())
            }

            /**
             * One changeset at [expected] from [since] (null: the whole collection), `If-None-Match` when [conditional],
             * verified over [base] merged with it; [Fetched.Unmergeable] when [since] is set and its changes do not
             * merge. The whole collection merges over nothing, and when even that is null (a record with no string
             * `id`), its changes are verified as served.
             */
            private fun changeset(
                signatures: ChangesetVerifier,
                expected: Long,
                since: Long?,
                conditional: Boolean,
                base: List<JsonObject>,
            ): Fetched {
                val fetched = client.fetchChangeset(expected, since, ifNoneMatch = conditional)
                if (fetched is ClientResult.Unchanged) {
                    backoff(fetched.backoffMillis)
                    lastStatus = fetched.httpStatus
                    return Fetched.Ended(
                        end(Ended(null, "304: the collection is at $since")),
                    )
                }
                val changeset = ok(fetched) { return Fetched.Ended(it) }
                gates.nearCap(fetched, "the changeset", RevoktLimits.MAX_JSON_BYTES)
                val merged = ContentSignature.merge(base, changeset.changes)
                if (merged == null && since != null) return Fetched.Unmergeable
                return when (val verification = signatures.verify(changeset, merged ?: changeset.changes)) {
                    is ChangesetVerification.Verified -> {
                        backoff(verification.backoffMillis)
                        val x5u = verification.x5uBody.size.toLong()
                        gates.nearCap(x5u, RevoktLimits.MAX_X5U_BYTES, "x5u") { "the x5u is $x5u bytes" }
                        Fetched.Verified(verification)
                    }

                    is ChangesetVerification.Failed -> {
                        Fetched.Unverified(verification)
                    }
                }
            }
        }

        /**
         * Step 6 for a verified changeset at [ts], before any body: the sync's end when it installs nothing ([SyncRules]:
         * `UNCHANGED`, `ROLLBACK_REFUSED`, or the re-flip of the served generation), else the install to make.
         */
        protected fun decide(ts: Long): Decision {
            val live = reads.liveTimestamp()
            val decision = SyncRules.decide(ts, record.watermarkMillis, live)
            // The live generation's install activated but its flip did not land: retry it, never stop (#190).
            // Never back: a pointer whose live is newer than the served generation and reads is left alone (#335 review).
            // The pointer is read once here, for the re-flip and for whether the UNCHANGED persists its poll (B169).
            val pointed = decision == SyncDecision.UNCHANGED && reads.pointed()
            val reflip = decision == SyncDecision.UNCHANGED && !pointed && !reads.newerLive(ts)
            if (!reflip) decided(decision, ts, pointed)?.let { return Decision.End(it) }
            if (reflip) {
                reflipped(ts)?.let { repaired ->
                    // The re-flip verified the served generation's changeset: a LAST_VERIFIED_POLL age restarts.
                    if (repaired.outcome == SyncOutcome.UNCHANGED) verifiedPoll()
                    return Decision.End(repaired)
                }
            }
            return Decision.Install(noneLoaded = live == null, repair = reflip)
        }

        /**
         * Spec §6.5's re-flip of the served generation at [ts], or null when its file or a blob does not pass Load's
         * steps 1 to 3, so the collection is installed instead (the heal-install). A file that fails steps 1 and 2 was
         * counted by [Reads.deltaBase]; a failed step 3 is counted here: each once.
         */
        private fun reflipped(ts: Long): SyncResult? {
            val served = snapshot.servedFile(dataset) ?: return null
            val stored = (stored { store.stored(served) } as? StoreRead.Found)?.value ?: return null
            val generationId = snapshot.snapshot.datasets[dataset]?.generationId
            if (stored.generationId != generationId || stored.timestampMillis != ts) return null
            if (!stored { store.blobsMatch(stored) }) {
                // Step 3 failed: a failed load, counted once, here; the heal-install's rewrite of its blobs is not
                // counted again, and neither is its read of the served file as a candidate (#335 review).
                reads.count(served)
                reads.countedBlobs += stored.blobNames
                return null
            }
            return installed(ts, noneLoaded = false, repair = true) { publication, updated ->
                reflip(stored, store, snapshot, publication, updated)
            }
        }

        /**
         * Ends the sync with the outcome of [flip] (an install, or the re-flip) of a generation at [ts], given its
         * publication and the `updater.json` to write: `INSTALLED`, pruned to when [InstallResult.Installed.prunable];
         * for a [repair] of the served generation (the re-flip or the heal-install, spec §6.5), `UNCHANGED` and never
         * pruned to.
         */
        protected fun installed(
            ts: Long,
            noneLoaded: Boolean,
            repair: Boolean,
            flip: (Publication, UpdaterRecord) -> InstallResult,
        ): SyncResult {
            val updated =
                UpdaterTransitions.after(
                    record,
                    source.sourceId,
                    null,
                    now,
                    ts,
                    serverBackoffMillis = backoff,
                    noneLoaded = noneLoaded,
                    verifiedPoll = freshness == Freshness.LAST_VERIFIED_POLL,
                )
            val publication =
                Publication(
                    fromSeed = false,
                    seedFormat = null,
                    staleGateOpen = true,
                    nowMillis = now,
                    counted = reads.counted.toSet(),
                )
            return when (val result = flip(publication, updated)) {
                is InstallResult.Installed -> {
                    next = updated
                    wrote = true
                    storeFailures += result.storeFailures
                    val outcome = if (repair) SyncOutcome.UNCHANGED else SyncOutcome.INSTALLED
                    val generations = if (repair) emptyMap() else mapOf(dataset to result.generationId)
                    val installed = result(outcome, null, emptyList(), generations)
                    done = installed
                    // Only over a pointer that read, every generation it named reading: never after a heal (#256) or a
                    // repair, and never beside a pointed generation that did not read (§6.5, fail closed).
                    if (result.prunable && !repair) store.pruneAfter(result.name, logger) { storeFailures++ }
                    installed
                }

                is InstallResult.Failed -> {
                    storeFailures += result.storeFailures
                    end(Ended(result.failure, "the install failed", cause = result.cause))
                }
            }
        }

        /**
         * The sync for a changeset at [ts] that [decision] does not install, or null; [pointed] when the pointer names
         * the served generation as `live`, read once by [decide] for an `UNCHANGED`.
         */
        private fun decided(
            decision: SyncDecision,
            ts: Long,
            pointed: Boolean,
        ): SyncResult? =
            when (decision) {
                SyncDecision.INSTALL -> {
                    null
                }

                SyncDecision.UNCHANGED -> {
                    verifiedPoll()
                    // Persisted only for the generation the pointer names (B169): a fallback served beside a newer live
                    // ages from this poll in memory, and its poll never reaches updater.json to be read for the newer one.
                    end(Ended(null, "$ts is live", verifiedAt = ts.takeIf(reads::behind), verifiedPoll = pointed))
                }

                SyncDecision.ROLLBACK_REFUSED -> {
                    end(Ended(SyncFailure.ROLLBACK_REFUSED, "$ts rolls back"))
                }
            }

        /** The checks on sizes before and around the bodies: the cap and the half-cap warnings (§4, §5.1 limits). */
        protected inner class Gates {
            /** The `CAP_NEAR_LIMIT` warnings of this sync (§4), on whatever result it ends with. */
            val nearCaps = ArrayList<RevoktWarning>()

            /** The items [nearCaps] warns about. */
            private val warned = HashSet<String>()

            /** A `CAP_NEAR_LIMIT` warning for [what]'s body when [result] read one above half of [cap] (§4). */
            fun nearCap(
                result: ClientResult<*>,
                what: String,
                cap: Long,
            ) {
                val size = (result as? ClientResult.Ok)?.bodyBytes ?: return
                nearCap(size, cap, what) { "$what is $size bytes" }
            }

            /**
             * A `CAP_NEAR_LIMIT` warning when [value] is above half of [cap], the `RevoktLimits` constant (§4), once per
             * [item] per sync: a reset that fetches the changeset twice warns about it once.
             */
            fun nearCap(
                value: Long,
                cap: Long,
                item: String,
                what: () -> String,
            ) {
                if (value > cap / 2 && warned.add(item)) {
                    nearCaps += warning(WarningCode.CAP_NEAR_LIMIT, "${what()}, above half of $cap")
                }
            }
        }

        /** What this sync reads of the store and the snapshot beyond `updater.json`, and the prune after an install. */
        protected inner class Reads {
            /** The generation files whose failure this sync counted, for the install ([Publication.counted]). */
            val counted = HashSet<String>()

            /** The blobs of a served generation whose step 3 failed and was counted: rewriting one counts nothing more. */
            val countedBlobs = HashSet<String>()

            /** Counts [name]'s failure, once. */
            fun count(name: String) {
                if (counted.add(name)) storeFailures++
            }

            /**
             * Whether the pointer's `live` is newer than [ts], the served generation's, and passes Load's steps 1 and 2
             * (an adopt the start task could not serve): the re-flip then leaves the pointer alone, so it never moves a
             * generation back (spec §6.5). A `live` that does not read is counted by the re-flip's own read.
             */
            fun newerLive(ts: Long): Boolean {
                val live = (stored { store.pointer() } as? StoreRead.Found)?.value?.live ?: return false
                val read = stored { store.stored(live) } as? StoreRead.Found ?: return false
                return read.value.timestampMillis > ts
            }

            /**
             * Whether `updater.json`'s cursor or watermark is behind [ts], the live generation's: an `UNCHANGED` sync then
             * writes it as the install of [ts] does (spec §6.5, the repair of a crash between a flip and its write).
             */
            fun behind(ts: Long): Boolean {
                val cursor = record.sources[source.sourceId]?.lastVerifiedLastModified
                val watermark = record.watermarkMillis
                return cursor == null || cursor < ts || watermark == null || watermark < ts
            }

            /**
             * The served generation's file, whose verified records a `_since` changeset is merged with (spec §6.5: "a
             * `_since` changeset is merged over the served generation's `records`") and whose `<ts>` is the `_since`
             * (§7.1), or null when there is none to merge with: no
             * generation served, or its file does not load through Load's steps 1 and 2. The served file is the one the
             * engine holds, which may not be the pointer's `live` after a flip that failed after activation, so the merge is
             * always over what is served, as Firefox merges over its local data.
             *
             * A served file that does not read means the sync fetches the whole collection. It counts a store failure
             * here, whatever the sync then does, and is noted in [counted] so the install's reads of the pointer's
             * generations and of its `previous` candidates do not count it again (#335 review): each fault once.
             */
            fun deltaBase(): GenerationFile? {
                val served = snapshot.servedFile(dataset) ?: return null
                val read = store.stored(served)
                if (read is StoreRead.Found) return read.value.file
                count(served)
                logger.safeLog(
                    LogLevel.WARN,
                    "${store.root}: the served generation $served does not load; fetching in full",
                )
                return null
            }

            /**
             * The signed `<ts>` of the dataset's live generation as the snapshot publishes it, for [SyncRules], never a
             * `LAST_VERIFIED_POLL` dataset's poll time; null when it has none (no generation loaded, §7.1: the stored
             * watermark is then not read).
             */
            fun liveTimestamp(): Long? {
                val live = snapshot.snapshot.datasets[dataset] ?: return null
                live.generationId ?: return null
                return live.signedTimestamp
            }

            /**
             * Whether the pointer names the served generation's file ([servedFile]) as `live`. Asked only for an
             * `UNCHANGED` decision, which needs a live generation; one with no stored file (none was ever written for it)
             * is never pointed to, and its install is retried.
             */
            fun pointed(): Boolean {
                val served = snapshot.servedFile(dataset) ?: return false
                return (stored { store.pointer() } as? StoreRead.Found)?.value?.live == served
            }
        }

        /**
         * [r]'s attachment under the sync's base ([SourceSync.attachmentBase]), which is read once for every dataset; a
         * failure of either ends the sync ([ok]).
         */
        protected inline fun attachment(
            r: CrliteRecord,
            failed: (SyncResult) -> Nothing,
        ): ByteArray {
            val base = ok(sharedBase(), failed)
            return ok(client.fetchAttachment(r, base), failed).toByteArray()
        }

        /** The sync's attachment base, read by the first dataset that needs it, a failure included (§7.1: once). */
        protected fun sharedBase(): ClientResult<String> =
            shared.attachmentBase ?: client.attachmentBase().also { shared.attachmentBase = it }

        /**
         * A `LAST_VERIFIED_POLL` dataset's `UNCHANGED` verified its changeset: the served generation is published again
         * with the poll's time as its `sourceTimestampMillis` (intermediates.md "Freshness"); `updater.json` takes it in
         * the end's write ([UpdaterTransitions.after]'s `verifiedPoll`).
         */
        private fun verifiedPoll() {
            if (freshness != Freshness.LAST_VERIFIED_POLL) return
            val current = snapshot.snapshot
            val live = current.datasets[dataset]?.takeIf { it.generationId != null } ?: return
            val polled = live.copy(sourceTimestampMillis = now)
            snapshot.publish(
                GenerationSnapshot(
                    current.generationEpoch + 1,
                    current.datasets + (dataset to polled),
                    current.coverageEndMillis,
                ),
            )
        }

        /** [result]'s value, its backoff and status kept; on a failure, [failed] with the sync it ends. */
        protected inline fun <T> ok(
            result: ClientResult<T>,
            failed: (SyncResult) -> Nothing,
        ): T {
            backoff(result.backoffMillis)
            result.httpStatus?.let { lastStatus = it }
            return when (result) {
                is ClientResult.Ok -> {
                    result.value
                }

                is ClientResult.Failed -> {
                    // A fetcher's fatal error during the body phase is an OutOfMemoryError during an install (§6.5).
                    if (installing && result.cause?.let(::isFatal) == true) storeFailures++
                    failed(end(Ended(result.failure, result.detail, cause = result.cause)))
                }

                // Only the conditional changeset fetch answers Unchanged, and [changeset] reads that one itself.
                is ClientResult.Unchanged -> {
                    failed(end(Ended(SyncFailure.INTERNAL_ERROR, "304 to an unconditional request")))
                }
            }
        }

        private fun unverified(failure: ChangesetVerification.Failed): SyncResult {
            backoff(failure.backoffMillis)
            failure.httpStatus?.let { lastStatus = it }
            return end(Ended(failure.failure, failure.detail, failure.cause))
        }

        protected fun refused(refusal: IndexBuild.Refused): SyncResult =
            end(Ended(refusal.failure, refusal.detail, refusal.cause))

        protected fun backoff(millis: Long?) {
            if (millis != null) backoff = maxOf(backoff ?: millis, millis)
        }

        /**
         * Ends the sync as [ended] without an install, deleting nothing: the `updater.json` record the loop writes
         * ([UpdaterTransitions.after]), then the result. A `LAST_VERIFIED_POLL` dataset's `UNCHANGED` verified its
         * changeset, so its record takes the poll's time.
         */
        protected fun end(ended: Ended): SyncResult {
            next =
                UpdaterTransitions.after(
                    record,
                    source.sourceId,
                    ended.failure,
                    now,
                    signedTimestampMillis = ended.verifiedAt,
                    serverBackoffMillis = backoff,
                    verifiedPoll = ended.verifiedPoll && freshness == Freshness.LAST_VERIFIED_POLL,
                )
            if (ended.outcome == SyncOutcome.FAILED) {
                val message = "${ended.failure}: ${ended.detail}"
                logger.safeLog(LogLevel.WARN, "${source.sourceId} ${store.root}: $message", ended.cause)
            }
            return result(ended.outcome, ended.failure, emptyList(), emptyMap(), ended.cause)
        }

        protected fun result(
            outcome: SyncOutcome,
            failure: SyncFailure?,
            warnings: List<RevoktWarning>,
            installed: Map<Dataset, String>,
            cause: Throwable? = null,
        ): SyncResult =
            SyncResult
                .Builder()
                .outcome(outcome)
                .atMillis(now)
                .installed(installed)
                .sourceId(source.sourceId)
                .dataset(dataset.takeIf { failure != null })
                .failure(failure)
                .httpStatus(if (failure == SyncFailure.BACKOFF) null else lastStatus)
                .cause(cause)
                .warnings(warnings + gates.nearCaps)
                .build()
    }

    protected fun warning(
        code: WarningCode,
        message: String,
    ): RevoktWarning =
        RevoktWarning
            .Builder()
            .code(code)
            .dataset(dataset)
            .message("${client.source.sourceId}: $message")
            .build()

    /**
     * How a sync that installs nothing ended: `UNCHANGED` when [failure] is null, else its outcome, `SKIPPED` or
     * `FAILED`. [verifiedAt] is the `<ts>` an `UNCHANGED` sync writes `updater.json` at as its install would, when the
     * file's cursor or watermark was behind it (spec §6.5); null writes the attempt fields only. [verifiedPoll] for an
     * `UNCHANGED` whose changeset verified, which a 304 never is.
     */
    protected class Ended(
        val failure: SyncFailure?,
        val detail: String,
        val cause: Throwable? = null,
        val verifiedAt: Long? = null,
        val verifiedPoll: Boolean = false,
    ) {
        val outcome: SyncOutcome get() = if (failure != null) failure.outcome else SyncOutcome.UNCHANGED
    }

    /** What [Attempt.decide] decided: the sync's [End], or the [Install] to make (spec §7.1, §6.5). */
    protected sealed interface Decision {
        class End(
            val result: SyncResult,
        ) : Decision

        /**
         * Install the changeset: [noneLoaded] when no generation was live at the decision, so the install sets the
         * watermark to `<ts>` (§7.1); [repair] for the heal-install of the served generation (spec §6.5), which stays
         * `UNCHANGED` and is never pruned after.
         */
        class Install(
            val noneLoaded: Boolean,
            val repair: Boolean,
        ) : Decision
    }
}

/**
 * What the datasets of one sync share (spec §7.1): one [ChangesetVerifier], so an x5u URL is fetched and validated once
 * per sync, and one attachment base result, read before the sync's first attachment fetch and kept even when it failed.
 */
internal class SourceSync(
    val signatures: ChangesetVerifier,
) {
    var attachmentBase: ClientResult<String>? = null
}

/** The failure key of a malformed pointer, beside the generation names [DatasetSync.recover] counts. */
private const val POINTER = "current"

/**
 * A store read that threw in a Load callback ([DatasetSync.storeRead]): at start the dataset's read stays unresolved;
 * in an install's load-back it is `STORE_FAILED` with its own cause ([installRecords]).
 */
internal class StoreReadThrew(
    cause: Throwable,
) : RuntimeException(cause)
