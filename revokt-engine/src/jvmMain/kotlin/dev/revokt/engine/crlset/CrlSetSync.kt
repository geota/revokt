// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 resolves types with a Kotlin 2.0 compiler that cannot read the 2.4 stdlib's metadata, so it reports the code
// after an inline lambda's non-local return or `Nothing` call as unreachable; kotlinc's own unreachable-code check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.engine.crlset

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.RevoktLimits
import dev.revokt.RevoktLogger
import dev.revokt.RevoktWarning
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.engine.fetch.ClientResult
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.InstallCancelled
import dev.revokt.engine.update.LoadedUpdater
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.update.SyncDecision
import dev.revokt.engine.update.SyncRules
import dev.revokt.engine.update.SyncRun
import dev.revokt.engine.update.UpdaterTransitions
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog

/**
 * The Chrome CRLSet source's updater (crlset.md): its own loop beside Remote Settings, its own store ([store], one
 * cohort) and `updater.json` entry keyed by its `sourceId`; the loader runs [recover] and [syncOnce] on its dispatcher.
 * The `Sequence` is the watermark (`watermarkMillis`) and the cursor (`lastVerifiedLastModified`), decided by
 * [SyncRules] as a signed `<ts>` is (§7.1). The published `CRLSET` generation carries the [CrlSetGeneration] as its path
 * evidence, `NotAfter` as its source timestamp ([Freshness.NOT_AFTER]) and the decimal `Sequence` as its id.
 */
internal class CrlSetSync(
    val client: CrlSetClient,
    val store: CrlSetStore,
    private val snapshot: SnapshotRef,
    private val logger: RevoktLogger,
    /**
     * `close()`'s lifecycle signal (spec §5.1), which an inline I/O executor cannot lose as it can lose the loader's
     * interrupt; the same signal is the [client]'s request admission boundary.
     */
    private val closed: () -> Boolean = { false },
) {
    /** Whether `close()` has cancelled the loader: its signal, or the loader's interrupt (read on the loader only). */
    private fun cancelled(): Boolean = closed() || Thread.currentThread().isInterrupted

    val sourceId: String get() = client.source.sourceId

    /**
     * Whether the start task's store read of this source threw and has not resolved since: no sync runs until a re-read
     * resolves (spec §7.1), and [syncOnce] re-reads first.
     */
    var unresolved: Boolean = true
        private set

    /** Whether the store step served no `live` generation; the due-time gate keeps every trigger due while it is set. */
    var servedNoLive: Boolean = true
        private set

    /** The candidates whose failure a run of [recover] counted since the store last resolved: each counted once. */
    private val countedFailures = HashSet<String>()

    /**
     * Failures a run of [recover] counted before a fatal error ended it: not yet reported, so the caller that catches
     * the error ([takeCarried]) or the next run reports them, each once.
     */
    private var carried = 0

    /**
     * The consecutive syncs whose re-read left the store unresolved, for the backoff before the next
     * ([dev.revokt.engine.update.PollSchedule.unresolvedRetryAtMillis], spec §5.1); 0 once it resolves. Held in memory
     * only.
     */
    var unresolvedReReads: Int = 0
        private set

    /** The candidates the last run of [recover] found not loading: a sync that re-read them counts them no second time. */
    private var lastFailed: Set<String> = emptySet()

    /**
     * A fatal error a sync's store re-read threw, which the sync ended `FAILED` with `INTERNAL_ERROR` on: the runtime
     * rethrows it once it has scheduled the next sync (spec §5.1, as for Remote Settings' re-read). Taken once.
     */
    private var fatal: Throwable? = null

    /** [fatal], cleared. */
    fun takeFatal(): Throwable? = fatal.also { fatal = null }

    /** The failures a fatal error carried out of [recover], reported once by the caller that caught it. */
    fun takeCarried(): Int = carried.also { carried = 0 }

    /**
     * store.md's crash recovery for this cohort: the pointer's `live`, then its `previous`, each through Load; the first
     * that loads is published. A malformed pointer and each candidate that does not load count a store failure once
     * until the store resolves, returned. A store read that throws leaves the source [unresolved], serves nothing and
     * counts one store failure until the store resolves; a fatal error propagates, the failures counted before it
     * carried ([takeCarried]). There is no CRLSet seed.
     */
    @Suppress("TooGenericExceptionCaught") // A store read that throws is no empty store (§7.1): it stays unresolved.
    fun recover(): Int {
        var failures = takeCarried()

        val failedNow = HashSet<String>()

        fun failed(name: String) {
            failedNow += name
            if (countedFailures.add(name)) failures++
        }
        unresolved = true
        lastFailed = failedNow
        try {
            servedNoLive = true
            val pointer =
                when (val read = store.pointer()) {
                    is StoreRead.Found -> read.value
                    StoreRead.Absent -> null
                    StoreRead.Malformed -> null.also { failed(POINTER) }
                }
            val candidates = listOfNotNull(pointer?.live, pointer?.previous)
            val served =
                candidates.indexOfFirst { name ->
                    val loaded = (store.load(name) as? StoreRead.Found)?.value
                    if (loaded == null) {
                        failed(name)
                        logger.safeLog(LogLevel.WARN, "${store.root}: the stored generation $name does not load")
                    } else {
                        publish(loaded)
                        logger.safeLog(LogLevel.INFO, "${store.root}: loaded the stored CRLSet ${loaded.sequence}")
                    }
                    loaded != null
                }
            servedNoLive = served != 0
            countedFailures.clear()
            unresolved = false
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t)) {
                // Counted candidates are kept for whoever catches the error; the fatal read itself counts no store
                // failure, as at every other loader boundary (a fatal throwable is INTERNAL_ERROR, not the store's).
                carried += failures
                throw t
            }
            failed(THREW)
            logger.safeLog(LogLevel.WARN, "${store.root}: a store read of the recovery chain threw", t)
        }
        return failures
    }

    /** Forgets a start-time read that threw: `resetStoredData()` deleted the store, so there is nothing left to re-read. */
    fun resolved() {
        unresolved = false
        unresolvedReReads = 0
        countedFailures.clear()
        servedNoLive = true
    }

    /**
     * One sync of the source at [nowMillis] (crlset.md "The update check", "Install, rollback and the store", "Sync
     * failures"): an unresolved store read re-read first (`STORE_FAILED` while it stays so, nothing written); then
     * `updater.json` (a read that throws is `STORE_FAILED` and writes nothing); `BACKOFF` under the source's backoff; the
     * update check for the live manifest version (a `204` beside it is `UNCHANGED`); the CRX, verified and parsed; the
     * rollback guard on its `Sequence` ([SyncRules]); and the install in store.md's order (file, load-back, publish,
     * flip, `updater.json`, prune). Every other end writes `updater.json` ([UpdaterTransitions.after]); each `FAILED`
     * code is a feed failure that advances nothing. Every throwable is caught: `STORE_FAILED` in a store access, else
     * `INTERNAL_ERROR`.
     */
    fun syncOnce(nowMillis: Long): SyncRun =
        Attempt(nowMillis.also { fatal = null }).run().also {
            // Only this attempt's own success, written to updater.json, lets the due-time gate skip again (spec §5.1):
            // never a timestamp that merely equals now.
            val stopReason = it.result.stopReason
            val succeeded = stopReason == null || stopReason == SyncStopReason.ROLLBACK_REFUSED
            if (succeeded && it.updater != null) servedNoLive = false
        }

    /**
     * Keeps every trigger due until a sync succeeds (spec §5.1): after a `resetStoredData()` that failed or deleted the
     * store, whose healing sync the gate must not skip.
     */
    fun holdDue() {
        servedNoLive = true
    }

    /** Publishes [generation] as the `CRLSET` dataset's live generation, `generationEpoch++`. */
    private fun publish(generation: CrlSetGeneration): Long {
        val current = snapshot.snapshot
        val published =
            DatasetGeneration(
                generationId = generation.generationId,
                freshness = Freshness.NOT_AFTER,
                fromSeed = false,
                sourceTimestampMillis = generation.file.notAfterSeconds * MILLIS_PER_SECOND,
                seedFormat = null,
                pending = false,
                staleGateOpen = true,
                generationFile = generation.name,
                pathEvidence = generation,
            )
        val epoch = current.generationEpoch + 1
        val datasets = current.datasets + (Dataset.CRLSET to published)
        snapshot.publish(GenerationSnapshot(epoch, datasets))
        return epoch
    }

    /** The generation the snapshot serves for `CRLSET`, or null. */
    private fun served(): CrlSetGeneration? =
        snapshot.snapshot.datasets[Dataset.CRLSET]
            ?.takeIf { it.generationId != null }
            ?.pathEvidence as? CrlSetGeneration

    /** One sync's state. */
    private inner class Attempt(
        private val now: Long,
    ) {
        private var storeFailures = 0

        /** The generations this sync's re-read already counted as not loading ([Before] counts them no second time). */
        private var counted: Set<String> = emptySet()
        private var storing = true
        private var record = UpdaterRecord()
        private var backoff: Long? = null
        private var lastStatus: Int? = null
        private val warnings = ArrayList<RevoktWarning>()

        /** The record this sync wrote; null when it wrote none. */
        private var written: UpdaterRecord? = null

        /** The result once the install flipped and wrote `updater.json`: nothing after may undo it. */
        private var done: SyncResult? = null

        /**
         * Set when the last cancellation check before the publish succeeds (the commit point): past it a cancellation no
         * longer stops the install ([cancel]).
         */
        private var committed = false

        @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable, an OutOfMemoryError too.
        fun run(): SyncRun {
            if (unresolved) {
                try {
                    storeFailures += recover()
                    counted = lastFailed
                } catch (t: Throwable) {
                    // Only a fatal error escapes recover(); the source stays unresolved, and nothing is fetched or written.
                    restoreInterrupt(t)
                    if (unresolvedReReads < Int.MAX_VALUE) unresolvedReReads++
                    storeFailures += takeCarried()
                    fatal = t
                    logger.safeLog(LogLevel.WARN, "$sourceId ${store.root}: INTERNAL_ERROR: the store re-read threw", t)
                    return SyncRun(result(SyncOutcome.FAILED, SyncStopReason.INTERNAL_ERROR, cause = t), storeFailures)
                }
            }
            if (unresolved) {
                if (unresolvedReReads < Int.MAX_VALUE) unresolvedReReads++
                logger.safeLog(LogLevel.WARN, "$sourceId ${store.root}: the store read is still unresolved")
                return SyncRun(result(SyncOutcome.FAILED, SyncStopReason.STORE_FAILED), storeFailures)
            }
            unresolvedReReads = 0
            val loaded =
                try {
                    LoadedUpdater.of(store.updater(now))
                } catch (t: Throwable) {
                    restoreInterrupt(t)
                    val fatal = isFatal(t)
                    if (!fatal) storeFailures++
                    val stopReason = if (fatal) SyncStopReason.INTERNAL_ERROR else SyncStopReason.STORE_FAILED
                    logger.safeLog(LogLevel.WARN, "$sourceId ${store.root}: $stopReason: reading updater.json threw", t)
                    return SyncRun(result(SyncOutcome.FAILED, stopReason, cause = t), storeFailures)
                }
            record = loaded.record
            storeFailures += loaded.storeFailures
            val result =
                try {
                    steps()
                } catch (t: Throwable) {
                    restoreInterrupt(t)
                    thrown(t)
                }
            return SyncRun(result, storeFailures, written)
        }

        private fun steps(): SyncResult {
            val backoffUntil = UpdaterTransitions.nextAttemptAtMillis(record, sourceId, now)
            if (backoffUntil != null && backoffUntil > now) {
                return end(SyncStopReason.BACKOFF, "under backoff until $backoffUntil")
            }
            storing = false
            val live = served()
            // No request is submitted once close() has cancelled the loader.
            if (cancelled()) return cancel()
            // A 204 answers only a check that named a live version (the client fails one that did not).
            val location =
                ok(client.updateCheck(live?.version)) { return it } ?: return repair(checkNotNull(live), null)
            if (cancelled()) return cancel()
            val bytes = ok(client.fetchCrx(location)) { return it }.toByteArray()
            if (bytes.size > RevoktLimits.MAX_CRX_BYTES / 2) {
                warnings += warning("the CRX is ${bytes.size} bytes, above half of ${RevoktLimits.MAX_CRX_BYTES}")
            }
            val read =
                when (val r = store.read(bytes)) {
                    is CrlSetRead.Read -> r
                    is CrlSetRead.Failed -> return end(r.failure.stopReason, r.detail)
                }
            val sequence = read.file.sequence
            return when (SyncRules.decide(sequence, record.watermarkMillis, live?.sequence)) {
                SyncDecision.ROLLBACK_REFUSED -> end(SyncStopReason.ROLLBACK_REFUSED, "Sequence $sequence rolls back")
                SyncDecision.INSTALL -> install(bytes, sequence, noneLoaded = live == null, repair = false, Before())
                SyncDecision.UNCHANGED -> repair(checkNotNull(live), bytes)
            }
        }

        /**
         * The live `Sequence` again: a verified CRX at it ([fetched], kept unwritten whatever its bytes) or a `204`
         * (null). `UNCHANGED` with the attempt fields alone when the pointer names the served file and `updater.json`
         * is not behind it; otherwise store.md's repairs, each from signed data, never from the unsigned `204` alone:
         * - the pointer names the served file but `updater.json` is behind: rewritten as the install's, once [fetched]
         *   verified or the served file loads (re-verified) again; a write that fails is `STORE_FAILED`;
         * - the pointer names a newer generation that loads: left as it is, never moved back;
         * - otherwise the re-flip to the served file once it loads, else the heal-install of [fetched], both `UNCHANGED`
         *   and never pruned after; with neither, `STORE_FAILED`.
         *
         * A `204` beside a pointer and `updater.json` that agree with the served generation loads nothing: it is no
         * disk-integrity check, and a damaged file is found at the next start's Load. When the repair needs a served
         * file that no longer loads, each `204` stays `STORE_FAILED` under backoff until a `302` brings a CRX, since the
         * check names the served version as crlset.md specifies (a full-download fallback is not specified).
         */
        private fun repair(
            live: CrlSetGeneration,
            fetched: ByteArray?,
        ): SyncResult {
            storing = true
            val before = Before()
            val pointer = (before.pointer as? StoreRead.Found)?.value
            if (pointer?.live == live.name) {
                val behind =
                    (record.watermarkMillis ?: Long.MIN_VALUE) < live.sequence ||
                        (record.sources[sourceId]?.lastVerifiedLastModified ?: Long.MIN_VALUE) < live.sequence
                if (!behind) return end(null, "Sequence ${live.sequence} is live")
                if (fetched == null && before.load(live.name) == null) {
                    return end(SyncStopReason.STORE_FAILED, "${live.name} does not load to repair updater.json from")
                }
                return end(null, "Sequence ${live.sequence} is live", verifiedAt = live.sequence)
            }
            val pointed = pointer?.live?.let(before::load)
            if (pointed != null && pointed.sequence > live.sequence) {
                return end(
                    null,
                    "the pointer names Sequence ${pointed.sequence}, newer than the served ${live.sequence}",
                )
            }
            val local = before.load(live.name)
            return when {
                local != null -> {
                    flip(
                        local,
                        noneLoaded = false,
                        repair = true,
                        published = false,
                        before,
                        prunable = false,
                    )
                }

                fetched != null -> {
                    install(fetched, live.sequence, noneLoaded = false, repair = true, before)
                }

                else -> {
                    end(
                        SyncStopReason.STORE_FAILED,
                        "${live.name} does not load and a 204 carries no CRX to heal it with",
                    )
                }
            }
        }

        /**
         * store.md's install of the verified CRX [bytes] at [sequence]: whether it may prune after, read from the pointer
         * and its generations as they were [before] the first write; the file, its load-back, then [flip].
         */
        private fun install(
            bytes: ByteArray,
            sequence: Long,
            noneLoaded: Boolean,
            repair: Boolean,
            before: Before,
        ): SyncResult {
            storing = true
            val prunable = before.prunable()
            if (cancelled()) return cancel()
            val name = store.putGeneration(bytes) { !cancelled() } ?: return cancel()
            val loaded = (store.load(name) as? StoreRead.Found)?.value?.takeIf { it.sequence == sequence }
            if (loaded == null) {
                storeFailures++
                return end(SyncStopReason.STORE_FAILED, "$name does not load back")
            }
            return flip(loaded, noneLoaded, repair, published = true, before, prunable)
        }

        /**
         * Publishes [generation] when [published] (an install; a re-flip's generation is already served), flips the
         * pointer to it with the first other candidate that loads as `previous` (the generation served before, then the
         * old `live` and `previous` as they read [before]), writes `updater.json` as the install of its `Sequence`, then
         * prunes when [prunable] and not a [repair], which stays `UNCHANGED`.
         */
        @Suppress("LongParameterList") // The flip's generation, its kind, and what it read before.
        private fun flip(
            generation: CrlSetGeneration,
            noneLoaded: Boolean,
            repair: Boolean,
            published: Boolean,
            before: Before,
            prunable: Boolean,
        ): SyncResult {
            val candidates = (listOfNotNull(served()?.name) + before.named).distinct().filter { it != generation.name }
            val previous = candidates.firstOrNull { before.load(it) != null }
            if (cancelled()) return cancel()
            // The commit point is this check's success: from it on, the publish, the flip and updater.json follow and the
            // install finishes under close() (spec §5.1 in-flight install); before it, the install is cancellable.
            committed = true
            if (published) publish(generation)
            store.point(Pointer(generation.name, previous))
            val updated =
                UpdaterTransitions.after(
                    record,
                    sourceId,
                    null,
                    now,
                    generation.sequence,
                    backoff,
                    noneLoaded = noneLoaded,
                )
            store.writeUpdater(updated, now)
            written = updated
            val outcome = if (repair) SyncOutcome.UNCHANGED else SyncOutcome.INSTALLED
            val installed = if (repair) emptyMap() else mapOf(Dataset.CRLSET to generation.generationId)
            val result = result(outcome, null, installed = installed).also { done = it }
            if (prunable && !repair) prune(generation)
            return result
        }

        /**
         * The one terminal path of a sync `close()` cancelled before its commit point (spec §5.1): `FAILED` with
         * `INTERNAL_ERROR` and [InstallCancelled], whichever step saw it (before a request, before the generation file
         * is written, before the publish and flip, or a verification or load-back that threw at the interrupt). Nothing
         * is published or flipped and nothing more is written, `updater.json` included, since the loader is stopping and
         * its storage may refuse an interrupted write. A CRX already written stays, named by no pointer: store.md's
         * failed install deletes nothing, since a content-addressed file may be another generation's, and the next
         * install reuses it or prune deletes it (§5.1's "deletes its own directory" predates the content-addressed
         * layout).
         */
        private fun cancel(): SyncResult =
            result(SyncOutcome.FAILED, SyncStopReason.INTERNAL_ERROR, cause = InstallCancelled())

        /**
         * The pointer as it read before this sync wrote anything, and each generation it names (or another candidate)
         * through Load, read once each and on demand: a malformed pointer and each that does not load count a store
         * failure once.
         */
        private inner class Before {
            val pointer: StoreRead<Pointer> =
                store.pointer().also { if (it is StoreRead.Malformed && POINTER !in counted) storeFailures++ }
            val named: List<String> =
                (pointer as? StoreRead.Found)?.value?.let { listOfNotNull(it.live, it.previous) }.orEmpty()
            private val loads = HashMap<String, CrlSetGeneration?>()

            fun load(name: String): CrlSetGeneration? {
                if (name !in loads) {
                    loads[name] =
                        (store.load(name) as? StoreRead.Found)?.value.also {
                            if (it == null && name !in counted) storeFailures++
                        }
                }
                return loads[name]
            }

            /** Whether the pointer read with every generation it names loading: only then may an install prune. */
            fun prunable(): Boolean = pointer is StoreRead.Found && named.all { load(it) != null }
        }

        /**
         * store.md's prune after an install of [installed]: keeps the generation files the pointer names and every newer
         * one (a higher `Sequence`) that loads, and deletes every other generation file. It deletes nothing unless the
         * pointer reads back as [installed] with every generation it names loading; a refusal or a throw is a store
         * failure and a warning.
         */
        @Suppress("TooGenericExceptionCaught", "ReturnCount") // §6.5: the loader catches every throwable.
        private fun prune(installed: CrlSetGeneration) {
            fun refuse(why: String) {
                storeFailures++
                logger.safeLog(LogLevel.WARN, "${store.root}: $why; not pruned")
            }
            try {
                val pointer = (store.pointer() as? StoreRead.Found)?.value ?: return refuse("the pointer does not read")
                if (pointer.live != installed.name) return refuse("the pointer does not read back as ${installed.name}")
                val named = listOfNotNull(pointer.live, pointer.previous)
                if (named.any {
                        store.load(
                            it,
                        ) !is StoreRead.Found
                    }
                ) {
                    return refuse("a pointed generation does not load")
                }
                val listed = store.generationNames()
                val doomed =
                    (listed - named.toSet()).filter { n ->
                        ((store.load(n) as? StoreRead.Found)?.value?.sequence ?: Long.MIN_VALUE) <= installed.sequence
                    }
                doomed.forEach(store::deleteGeneration)
            } catch (t: Throwable) {
                restoreInterrupt(t)
                storeFailures++
                logger.safeLog(LogLevel.WARN, "pruning ${store.root} failed", t)
            }
        }

        /** [result]'s value when it is [ClientResult.Ok]; else the sync ends with its failure through [ended]. */
        private inline fun <T> ok(
            result: ClientResult<T>,
            ended: (SyncResult) -> Nothing,
        ): T {
            result.httpStatus?.let { lastStatus = it }
            result.backoffMillis?.let { b -> backoff = maxOf(backoff ?: 0L, b) }
            return when (result) {
                is ClientResult.Ok -> result.value
                is ClientResult.Failed -> ended(end(result.stopReason, result.detail, result.cause))
                is ClientResult.Unchanged -> error("no CRLSet request is conditional")
            }
        }

        /**
         * The sync after [t] escaped a step. Once the install has flipped and written `updater.json` it stays: the throw is
         * a store failure. Otherwise a non-fatal throw in a store access is `STORE_FAILED`, anything else
         * `INTERNAL_ERROR`, both counting a store failure.
         */
        private fun thrown(t: Throwable): SyncResult {
            done?.let {
                storeFailures++
                logger.safeLog(LogLevel.WARN, "$sourceId ${store.root}: threw after the install", t)
                return it
            }
            if (!committed && cancelled()) return cancel()
            val storeFailure = storing && !isFatal(t)
            if (storeFailure) storeFailures++
            return end(
                if (storeFailure) SyncStopReason.STORE_FAILED else SyncStopReason.INTERNAL_ERROR,
                "the sync threw",
                t,
            )
        }

        /**
         * Ends a sync that installed nothing: `UNCHANGED` when [stopReason] is null, else its outcome. `updater.json` is
         * written with the attempt fields, the failure count and the backoff ([UpdaterTransitions.after]), and as the
         * install of [verifiedAt] when given (an `UNCHANGED` whose record was behind the live `Sequence`), a repair whose
         * write failing is `STORE_FAILED`.
         */
        @Suppress("TooGenericExceptionCaught") // §6.5: the failure path catches every throwable too.
        private fun end(
            stopReason: SyncStopReason?,
            detail: String,
            cause: Throwable? = null,
            verifiedAt: Long? = null,
        ): SyncResult {
            if (!committed && cancelled()) return cancel()
            val next =
                UpdaterTransitions.after(
                    record,
                    sourceId,
                    stopReason,
                    now,
                    signedTimestampMillis = verifiedAt,
                    serverBackoffMillis = backoff.takeIf { stopReason != SyncStopReason.BACKOFF },
                )
            try {
                store.writeUpdater(next, now)
                written = next
            } catch (t: Throwable) {
                restoreInterrupt(t)
                storeFailures++
                logger.safeLog(LogLevel.WARN, "writing ${store.root}/updater.json failed", t)
                // A repair that did not land is FAILED (store.md), its cursor and watermark left as they were.
                if (verifiedAt != null) return end(SyncStopReason.STORE_FAILED, "the updater.json repair failed", t)
            }
            val outcome = stopReason?.outcome ?: SyncOutcome.UNCHANGED
            if (outcome == SyncOutcome.FAILED) logger.safeLog(LogLevel.WARN, "$sourceId: $stopReason: $detail", cause)
            return result(outcome, stopReason, cause = cause)
        }

        fun result(
            outcome: SyncOutcome,
            stopReason: SyncStopReason?,
            installed: Map<Dataset, String> = emptyMap(),
            cause: Throwable? = null,
        ): SyncResult =
            SyncResult
                .Builder()
                .outcome(outcome)
                .atMillis(now)
                .installed(installed)
                .sourceId(sourceId)
                .dataset(Dataset.CRLSET.takeIf { stopReason != null })
                .stopReason(stopReason)
                .httpStatus(if (stopReason == SyncStopReason.BACKOFF) null else lastStatus)
                .cause(cause)
                .warnings(warnings)
                .build()

        private fun warning(message: String): RevoktWarning =
            RevoktWarning
                .Builder()
                .code(WarningCode.CAP_NEAR_LIMIT)
                .dataset(Dataset.CRLSET)
                .message("$sourceId: $message")
                .build()
    }

    private companion object {
        const val MILLIS_PER_SECOND = 1_000L

        /** The failure key of a malformed pointer, beside the generation names [recover] counts. */
        const val POINTER = "current"

        /** The failure key of a store read of the recovery chain that threw: one fault until the store resolves. */
        const val THREW = "threw"
    }
}
