// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 resolves types with a Kotlin 2.0 compiler that cannot read the 2.4 stdlib's metadata, so it reports the code
// after an inline lambda's non-local return or `Nothing` call as unreachable; kotlinc's own unreachable-code check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevocationEngine
import dev.revokt.RevoktLimits
import dev.revokt.RevoktLogger
import dev.revokt.RevoktWarning
import dev.revokt.SignatureVerifier
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.engine.fetch.ChangesListing
import dev.revokt.engine.fetch.ChangesetVerifier
import dev.revokt.engine.fetch.ClientResult
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.seed.SeedRead
import dev.revokt.engine.store.SourceRecord
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog

/**
 * The updater of one Remote Settings source (spec §7.1 "Datasets in one sync"): [syncOnce] reads `monitor/changes` once
 * and then syncs each dataset's collection on its own ([DatasetSync.sync]), in the order `CRLITE`, `ONECRL`,
 * `INTERMEDIATES`, `CT_LOGS` ([SYNC_ORDER]), each with its own `updater.json`, watermark, cursor and `lastVerified*`, so one
 * dataset's failure never stops or rolls back another's install. The schedule is the loader's (#147), which runs
 * [syncOnce] on its dispatcher, never two at once.
 *
 * The source has one backoff and one `consecutiveFailures`, as Firefox has one poll and one server backoff for every
 * collection: they are written into every dataset's `updater.json` ([UpdaterTransitions.sourceAfter]) and read as the
 * longest backoff and the highest count any of them holds (B156). A sync under that backoff is `SKIPPED` with
 * `BACKOFF` whole, with nothing fetched, and a sync with any `FAILED` dataset is a feed failure.
 */
@OptIn(dev.revokt.RevoktInternalApi::class)
internal class RemoteSettingsSync(
    datasets: List<DatasetSync>,
    private val verifier: SignatureVerifier,
    private val logger: RevoktLogger,
) {
    private val datasets: List<DatasetSync> = datasets.sortedBy { SYNC_ORDER.indexOf(it.dataset) }

    init {
        require(this.datasets.isNotEmpty()) { "a source syncs at least one dataset" }
        require(this.datasets.all { it.dataset in SYNC_ORDER }) { "a Remote Settings source syncs only $SYNC_ORDER" }
        require(
            this.datasets
                .map { it.dataset }
                .toSet()
                .size == this.datasets.size,
        ) { "a dataset is synced once" }
        val source =
            this.datasets
                .first()
                .client.source
        require(this.datasets.all { it.client.source == source }) { "every dataset is of one source" }
    }

    private val client = this.datasets.first().client
    private val sourceId = client.source.sourceId

    /**
     * One sync at [nowMillis], the loader's one clock read for it (spec §5.1, §7.1):
     * 1. A dataset whose start-time store read is unresolved is read again first ([DatasetSync.recover]); while it stays
     *    unresolved it is `FAILED` with `STORE_FAILED`, fetches and writes nothing and leaves the source's count to the
     *    others (spec §7.1: no sync after a stored-generation read that threw until it resolves).
     *    Each dataset's `updater.json` is read. One whose read throws is `FAILED` with `STORE_FAILED` (`INTERNAL_ERROR`
     *    for a fatal throwable), writes nothing (#209) and leaves the source's count to the others.
     * 2. Under the source's backoff (the latest `backoffUntilMillis` after now) → `SKIPPED` (`BACKOFF`) whole, with no
     *    request made: each dataset's attempt fields written.
     * 3. `monitor/changes`, read once; each dataset takes its collection's `_expected` from it (one that lists it other
     *    than once fails that dataset with `CHANGESET_MALFORMED`), and a failed poll (its fetch, or a body that is not a
     *    changeset envelope) fails every dataset with its code, so the sync's `dataset` is the first, `CRLITE`.
     * 4. Each dataset's sync, in order, sharing one x5u result per URL and one attachment base ([SourceSync]).
     * 5. The source's one backoff and count from the sync's outcome, written into each dataset's `updater.json` with
     *    that dataset's own fields (an install's record again only when they changed).
     *
     * `SyncResult.installed` lists every dataset installed; `outcome`, `stopReason`, `httpStatus` and `cause` are the first
     * `FAILED` dataset's in order, else the first `SKIPPED` dataset's, else `INSTALLED` when any dataset installed and
     * `UNCHANGED` otherwise, with the last response's status; `dataset` names the dataset they come from, null for
     * `INSTALLED`, `UNCHANGED` and a whole-sync `SKIPPED`. Each dataset's `CAP_NEAR_LIMIT` warnings follow the poll's.
     * A dataset whose store read is unresolved is re-read first, over [seedRead], the seed read this sync's re-reads
     * share. [beforeCtLogs] runs once every dataset but `CT_LOGS` has ended, before the list is fetched: no handshake
     * waits for it (spec §5.1 "Readiness"). It does not throw.
     */
    fun syncOnce(
        nowMillis: Long,
        beforeCtLogs: () -> Unit = {},
        seedRead: () -> SeedRead? = { null },
    ): SyncRun = SyncPass(nowMillis, beforeCtLogs, seedRead).run()

    /**
     * The start task's store step for every dataset but `CRLITE`, whose chain is the runtime's: each one's [DatasetSync.recover]
     * at [nowMillis], in sync order, [read] the seed read the logical load shares; the store failures counted.
     */
    fun recover(
        nowMillis: Long,
        read: SeedRead? = null,
        skip: Dataset? = null,
    ): Int = otherSyncs.filter { it.dataset != skip }.sumOf { it.recover(nowMillis, read) }

    /** [recover] at [nowMillis]'s reading, which is read only when there is another dataset, but [skip] (run already). */
    fun recover(
        nowMillis: () -> Long,
        read: SeedRead? = null,
        skip: Dataset? = null,
    ): Int = if (otherSyncs.isEmpty()) 0 else recover(nowMillis(), read, skip)

    /**
     * What the stored `updater.json`s say of the source, as its next sync would read them, for
     * `RevoktState.signedSourceFailing` before one runs (spec §4, §7.1): the highest `consecutiveFailures` any file
     * holds (B156), in the first dataset's record (`CRLITE`'s, the one a sync leaves the state) that says when data
     * last verified ([UpdaterTransitions.lastVerifiedAtMillis]), else in any. Null when no file reads.
     * A read that throws is logged and leaves its file out; a fatal error propagates. Reads no clock: the record is for
     * the state alone, which reads no backoff, so none is kept.
     */
    @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable.
    fun storedRecord(): UpdaterRecord? {
        val records =
            datasets.mapNotNull { d ->
                try {
                    (d.store.updater(nowMillis = 0) as? StoreRead.Found)?.value?.record
                } catch (t: Throwable) {
                    restoreInterrupt(t)
                    if (isFatal(t)) throw t
                    logger.safeLog(LogLevel.WARN, "$sourceId ${d.store.root}: reading updater.json at start threw", t)
                    null
                }
            }
        val timed = records.firstOrNull { UpdaterTransitions.lastVerifiedAtMillis(it, sourceId) != null }
        val base = timed ?: records.firstOrNull() ?: return null
        val source =
            (base.sources[sourceId] ?: SourceRecord()).copy(
                consecutiveFailures = records.maxOf { it.sources[sourceId]?.consecutiveFailures ?: 0 },
                backoffUntilMillis = null,
            )
        return base.copy(sources = base.sources + (sourceId to source))
    }

    /** `resetStoredData()` deleted the store: no dataset's start-time read is left unresolved. */
    fun resolved() {
        datasets.forEach { it.resolved() }
    }

    /** The source's datasets other than `CRLITE`, in sync order, for the snapshot's entries and the due-time gate. */
    val otherSyncs: List<DatasetSync> get() = datasets.filter { it.dataset != Dataset.CRLITE }

    /** [otherSyncs]' datasets. */
    val others: List<Dataset> get() = otherSyncs.map { it.dataset }

    /** One dataset's end in a sync: its [run], or [threw] when its `updater.json` read threw and nothing ran. */
    private class Ended(
        val dataset: DatasetSync,
        val result: SyncResult,
        val run: DatasetRun?,
        val threw: Boolean,
    ) {
        val succeeded: Boolean get() = UpdaterTransitions.succeeded(result.stopReason)
    }

    private inner class SyncPass(
        private val now: Long,
        private val beforeCtLogs: () -> Unit,
        /** The seed read a dataset's re-read shares with the runtime's `CRLITE` re-read this sync (B172), when one runs. */
        private val seedRead: () -> SeedRead?,
    ) {
        private var storeFailures = 0
        private val warnings = ArrayList<RevoktWarning>()

        /** Runs [beforeCtLogs] when [d], about to be synced, is the log list. */
        private fun beginning(d: DatasetSync) {
            if (d.dataset == Dataset.CT_LOGS) beforeCtLogs()
        }

        /**
         * The sync. A throw that escapes a step here (the poll, a listing's read, a logger's fatal error) ends every
         * dataset that has not ended yet as `FAILED` with `INTERNAL_ERROR`, as a lone dataset's sync did (§6.5: every
         * loader task catches `Throwable`): each readable one's `updater.json` written with the source's count
         * advanced and its failure backoff, and nothing escapes [syncOnce].
         */
        @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable, an OutOfMemoryError too.
        fun run(): SyncRun {
            val ends = LinkedHashMap<DatasetSync, Ended>()
            val loaded = LinkedHashMap<DatasetSync, LoadedUpdater?>()
            var listing: ClientResult<ChangesListing>? = null
            try {
                for (d in datasets) loaded[d] = read(d, ends)
                val records = loaded.values.filterNotNull().map { it.record }
                val backoffUntil =
                    records.mapNotNull { UpdaterTransitions.nextAttemptAtMillis(it, sourceId, now) }.maxOrNull()
                if (backoffUntil != null && backoffUntil > now) return backedOff(loaded)
                listing = if (loaded.values.any { it != null }) client.pollListing() else null
                listing?.let(::nearCap)
                val shared = SourceSync(ChangesetVerifier(client, verifier, now))
                for (d in datasets) {
                    val updater = loaded[d] ?: continue
                    beginning(d)
                    val expected =
                        when (val polled = checkNotNull(listing)) {
                            is ClientResult.Ok -> d.client.expected(polled)

                            // monitor/changes is never conditional, so this is a failure.
                            else -> polled as ClientResult.Failed
                        }
                    val run = d.sync(now, updater, expected, shared)
                    ends[d] = Ended(d, run.result, run, threw = false)
                }
            } catch (t: Throwable) {
                restoreInterrupt(t)
                for (d in datasets) if (d !in ends) ends[d] = crashed(d, loaded[d], t)
                logger.safeLog(LogLevel.WARN, "$sourceId: INTERNAL_ERROR: the sync threw", t)
            }
            val ordered = datasets.map { ends.getValue(it) }
            val records = loaded.values.filterNotNull().map { it.record }
            val backoffs = listOfNotNull(listing?.backoffMillis) + ordered.mapNotNull { it.run?.serverBackoffMillis }
            val written = writeAll(ordered, records, backoffs.maxOrNull())
            return SyncRun(
                result(ordered),
                storeFailures + ordered.sumOf { it.run?.storeFailures ?: 0 },
                written,
                succeeded = written != null && ordered.first().succeeded,
            )
        }

        /**
         * [d]'s `updater.json`, or null when [d] runs nothing this sync, its end then in [ends]: its start-time read
         * stays unresolved after a re-read, or its `updater.json` read threw (#209).
         */
        @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable, an OutOfMemoryError too.
        private fun read(
            d: DatasetSync,
            ends: MutableMap<DatasetSync, Ended>,
        ): LoadedUpdater? {
            // Only a dataset with a seed part reads the seed: an intermediates retry opens no archive.
            val seeded = d.chain.seed != null && d.chain.seedEnabled
            if (d.unresolved) storeFailures += d.recover(now, if (seeded) seedRead() else null)
            if (d.unresolved) {
                logger.safeLog(LogLevel.WARN, "$sourceId ${d.store.root}: the store read is still unresolved")
                ends[d] = Ended(d, stopped(SyncStopReason.STORE_FAILED, d.dataset, null, null), null, threw = true)
                return null
            }
            return try {
                LoadedUpdater.of(d.store.updater(now))
            } catch (t: Throwable) {
                restoreInterrupt(t)
                ends[d] = unread(d, t)
                null
            }
        }

        /**
         * [d]'s end when [t] escaped the loop before [d]'s sync ended: `FAILED` with `INTERNAL_ERROR`, its record the
         * failure's when its `updater.json` read ([loaded]), else nothing written.
         */
        private fun crashed(
            d: DatasetSync,
            loaded: LoadedUpdater?,
            t: Throwable,
        ): Ended {
            val result = stopped(SyncStopReason.INTERNAL_ERROR, d.dataset, null, t)
            loaded ?: return Ended(d, result, null, threw = true)
            val record = UpdaterTransitions.after(loaded.record, sourceId, SyncStopReason.INTERNAL_ERROR, now)
            return Ended(d, result, DatasetRun(result, loaded.storeFailures, record, false, null), threw = false)
        }

        /** [d]'s end when its `updater.json` read threw [t]: nothing ran and nothing is written (#209). */
        private fun unread(
            d: DatasetSync,
            t: Throwable,
        ): Ended {
            val fatal = isFatal(t)
            if (!fatal) storeFailures++
            val stopReason = if (fatal) SyncStopReason.INTERNAL_ERROR else SyncStopReason.STORE_FAILED
            logger.safeLog(LogLevel.WARN, "$sourceId ${d.store.root}: $stopReason: reading updater.json threw", t)
            return Ended(d, stopped(stopReason, d.dataset, null, t), null, threw = true)
        }

        /**
         * The whole sync under the source's backoff: `SKIPPED` with `BACKOFF`, no request made, and each readable
         * dataset's attempt fields written (spec §5.1: "setting `lastSync` and both `lastAttemptAtMillis` fields").
         */
        private fun backedOff(loaded: Map<DatasetSync, LoadedUpdater?>): SyncRun {
            val records = loaded.values.filterNotNull().map { it.record }
            val source = UpdaterTransitions.sourceAfter(records, sourceId, SyncStopReason.BACKOFF, now, null)
            var first: UpdaterRecord? = null
            for ((d, updater) in loaded) {
                storeFailures += updater?.storeFailures ?: continue
                val next = UpdaterTransitions.after(updater.record, sourceId, SyncStopReason.BACKOFF, now)
                val kept = write(d, patched(next, source))
                // A SKIPPED/BACKOFF sync is a completed attempt (B10): each other dataset's seed gate opens on it too.
                if (kept != null && d.dataset != Dataset.CRLITE) d.openSeedGate(kept)
                if (d == datasets.first()) first = kept
            }
            return SyncRun(stopped(SyncStopReason.BACKOFF, null, null, null), storeFailures, first)
        }

        /**
         * Writes each dataset's record with the source's one backoff and count after [ordered]'s outcome; returns the
         * first dataset's record as written (null when it wrote none), for the schedule and the seed `STALE` gate.
         */
        private fun writeAll(
            ordered: List<Ended>,
            records: List<UpdaterRecord>,
            serverBackoff: Long?,
        ): UpdaterRecord? {
            // A dataset whose updater.json read threw leaves the count to the others, as a lone one writes nothing.
            val counted = ordered.filter { !it.threw }.map { it.result }
            val failure =
                (
                    counted.firstOrNull { it.outcome == SyncOutcome.FAILED }
                        ?: counted.firstOrNull { it.outcome == SyncOutcome.SKIPPED }
                )?.stopReason
            val source = UpdaterTransitions.sourceAfter(records, sourceId, failure, now, serverBackoff)
            var first: UpdaterRecord? = null
            for (e in ordered) {
                val run = e.run ?: continue
                val record = run.record
                val next = patched(record, source)
                // An install wrote its record at the flip: written again only when the source's fields changed.
                val kept = if (run.written && next == record) record else write(e.dataset, next)
                (kept ?: record.takeIf { run.written })?.let {
                    if (e.succeeded) e.dataset.noteSuccess()
                    // CRLite's seed gate is the runtime's (it reads the first record below); each other dataset's its own.
                    if (e.dataset.dataset != Dataset.CRLITE) e.dataset.openSeedGate(it)
                }
                if (e.dataset == datasets.first()) first = kept ?: record.takeIf { run.written }
            }
            return first
        }

        /** [record] with the source's one backoff and count from [source]. */
        private fun patched(
            record: UpdaterRecord,
            source: SourceRecord,
        ): UpdaterRecord {
            // Every record a dataset ends with has the source's entry (UpdaterTransitions.after writes it).
            val own = record.sources.getValue(sourceId)
            val entry =
                own.copy(
                    consecutiveFailures = source.consecutiveFailures,
                    backoffUntilMillis = source.backoffUntilMillis,
                )
            return record.copy(sources = record.sources + (sourceId to entry))
        }

        /** Writes [record] as [d]'s `updater.json`: the record written, or null when the write threw (a store failure). */
        @Suppress("TooGenericExceptionCaught") // §6.5: the failure path catches every throwable too.
        private fun write(
            d: DatasetSync,
            record: UpdaterRecord,
        ): UpdaterRecord? =
            try {
                d.store.writeUpdater(record, now)
                record
            } catch (t: Throwable) {
                restoreInterrupt(t)
                storeFailures++
                logger.safeLog(LogLevel.WARN, "writing ${d.store.root}/updater.json failed", t)
                null
            }

        /** A `CAP_NEAR_LIMIT` warning when `monitor/changes` read a body above half of `MAX_JSON_BYTES` (§4). */
        private fun nearCap(listing: ClientResult<ChangesListing>) {
            val size = (listing as? ClientResult.Ok)?.bodyBytes ?: return
            val cap = RevoktLimits.MAX_JSON_BYTES
            if (size <= cap / 2) return
            warnings +=
                RevoktWarning
                    .Builder()
                    .code(WarningCode.CAP_NEAR_LIMIT)
                    .message("$sourceId: monitor/changes is $size bytes, above half of $cap")
                    .build()
        }

        /** The sync's result from each dataset's, in order (spec §7.1 "Datasets in one sync"). */
        private fun result(ordered: List<Ended>): SyncResult {
            val results = ordered.map { it.result }
            val first =
                results.firstOrNull { it.outcome == SyncOutcome.FAILED }
                    ?: results.firstOrNull { it.outcome == SyncOutcome.SKIPPED }
            val installed = LinkedHashMap<Dataset, String>()
            results.forEach { installed.putAll(it.installed) }
            val outcome =
                first?.outcome ?: if (installed.isEmpty()) SyncOutcome.UNCHANGED else SyncOutcome.INSTALLED
            return SyncResult
                .Builder()
                .outcome(outcome)
                .atMillis(now)
                .installed(installed)
                .sourceId(sourceId)
                .dataset(first?.dataset)
                .stopReason(first?.stopReason)
                // The first FAILED or SKIPPED dataset's status, else the last response's (§7.1).
                .httpStatus(
                    if (first !=
                        null
                    ) {
                        first.httpStatus
                    } else {
                        results.lastOrNull { it.httpStatus != null }?.httpStatus
                    },
                ).cause(first?.cause)
                .warnings(warnings + results.flatMap { it.warnings })
                .build()
        }

        /** A sync or dataset that stopped with [stopReason] before it fetched anything. */
        private fun stopped(
            stopReason: SyncStopReason,
            dataset: Dataset?,
            httpStatus: Int?,
            cause: Throwable?,
        ): SyncResult =
            SyncResult
                .Builder()
                .outcome(stopReason.outcome)
                .atMillis(now)
                .sourceId(sourceId)
                .dataset(dataset)
                .stopReason(stopReason)
                .httpStatus(httpStatus)
                .cause(cause)
                .build()
    }

    companion object {
        /**
         * The updater of the source over [client], its `CRLITE` dataset over [store] in [engine] and the [others] it makes
         * from the client, or null when no fetching source serves CRLite (either is null).
         */
        @Suppress("LongParameterList") // The runtime's parts the datasets sync into.
        fun of(
            client: RemoteSettingsClient?,
            store: StoreLayout?,
            engine: RevocationEngine,
            snapshot: SnapshotRef,
            verifier: SignatureVerifier,
            logger: RevoktLogger,
            others: (RemoteSettingsClient) -> List<DatasetSync>,
        ): RemoteSettingsSync? {
            if (client == null || store == null) return null
            val crlite = CrliteDatasetSync(client, store, engine, snapshot, logger)
            return RemoteSettingsSync(listOf(crlite) + others(client), verifier, logger)
        }

        /** The datasets of a Remote Settings source, in the order one sync syncs them (spec §7.1). */
        val SYNC_ORDER: List<Dataset> =
            listOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES, Dataset.CT_LOGS)
    }
}
