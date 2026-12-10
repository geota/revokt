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
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.WarningCode
import dev.revokt.engine.fetch.ClientResult
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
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
 * The Chrome CRLSet source's updater (crlset.md): Google's component-updater CRX source, which syncs beside Remote
 * Settings with its own loop, store ([store], one cohort) and `updater.json` entry keyed by its `sourceId`. The loader
 * runs [recover] in the start task's store step and [syncOnce] in each sync, on its dispatcher, never two at once.
 *
 * The `Sequence` orders CRLSets as the signed `<ts>` orders Remote Settings generations (§7.1): it is the watermark
 * (`updater.json`'s `watermarkMillis`) and the source's cursor (`lastVerifiedLastModified`), and [SyncRules] decides
 * against the higher of it and the live `Sequence`. The generation published for `CRLSET` carries the
 * [CrlSetGeneration] as its path evidence, `NotAfter` as its source timestamp ([Freshness.NOT_AFTER]) and the decimal
 * `Sequence` as its id.
 */
internal class CrlSetSync(
    val client: CrlSetClient,
    val store: CrlSetStore,
    private val snapshot: SnapshotRef,
    private val logger: RevoktLogger,
) {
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
     * store.md's crash recovery for this cohort: the pointer's `live`, then its `previous`, each through Load; the first
     * that loads is published. A malformed pointer and each candidate that does not load count a store failure once
     * until the store resolves, returned. A store read that throws leaves the source [unresolved] and serves nothing; a
     * fatal error propagates. There is no CRLSet seed.
     */
    @Suppress("TooGenericExceptionCaught") // A store read that throws is no empty store (§7.1): it stays unresolved.
    fun recover(): Int {
        var failures = 0

        fun failed(name: String) {
            if (countedFailures.add(name)) failures++
        }
        unresolved = true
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
            if (isFatal(t)) throw t
            logger.safeLog(LogLevel.WARN, "${store.root}: a store read of the recovery chain threw", t)
        }
        return failures
    }

    /** Forgets a start-time read that threw: `resetState()` deleted the store, so there is nothing left to re-read. */
    fun resolved() {
        unresolved = false
        countedFailures.clear()
    }

    /**
     * One sync of the source at [nowMillis] (crlset.md "The update check", "Install, rollback and the store", "Sync
     * failures"):
     * 1. A store read the start task left unresolved is re-read first ([recover]); while it stays unresolved the sync
     *    is `FAILED` with `STORE_FAILED` and fetches and writes nothing.
     * 2. `updater.json` is read; a read that throws is `FAILED` with `STORE_FAILED` (`INTERNAL_ERROR` for a fatal one) and
     *    writes nothing.
     * 3. Under the source's `backoffUntilMillis`: `SKIPPED` with `BACKOFF`, nothing fetched.
     * 4. The update check for the live generation's manifest version; a `204` beside it is `UNCHANGED`.
     * 5. The CRX it names, verified and parsed ([CrlSetStore.read]).
     * 6. The rollback guard on its `Sequence` ([SyncRules]): `ROLLBACK_REFUSED`, `UNCHANGED` (a store repair when the
     *    pointer does not name the served generation as `live`), or the install in store.md's order: the generation file,
     *    its load-back, the publish (`generationEpoch++`), the pointer flip and `updater.json`, then prune.
     *
     * Every outcome but an install's writes `updater.json` at its end ([UpdaterTransitions.after]). Each `FAILED` code is
     * a feed failure that advances nothing, with §7.1's backoff. Every throwable is caught: `STORE_FAILED` for a
     * non-fatal one in a store access, else `INTERNAL_ERROR`.
     */
    fun syncOnce(nowMillis: Long): SyncRun = Attempt(nowMillis).run()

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
        snapshot.publish(GenerationSnapshot(epoch, datasets, current.coverageEndMillis))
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
        private var storing = true
        private var record = UpdaterRecord()
        private var backoff: Long? = null
        private var lastStatus: Int? = null
        private val warnings = ArrayList<RevoktWarning>()

        /** The record this sync wrote; null when it wrote none. */
        private var written: UpdaterRecord? = null

        /** The result once the install flipped and wrote `updater.json`: nothing after may undo it. */
        private var done: SyncResult? = null

        @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable, an OutOfMemoryError too.
        fun run(): SyncRun {
            if (unresolved) storeFailures += recover()
            if (unresolved) {
                logger.safeLog(LogLevel.WARN, "$sourceId ${store.root}: the store read is still unresolved")
                return SyncRun(result(SyncOutcome.FAILED, SyncFailure.STORE_FAILED), storeFailures)
            }
            val loaded =
                try {
                    LoadedUpdater.of(store.updater(now))
                } catch (t: Throwable) {
                    restoreInterrupt(t)
                    val fatal = isFatal(t)
                    if (!fatal) storeFailures++
                    val failure = if (fatal) SyncFailure.INTERNAL_ERROR else SyncFailure.STORE_FAILED
                    logger.safeLog(LogLevel.WARN, "$sourceId ${store.root}: $failure: reading updater.json threw", t)
                    return SyncRun(result(SyncOutcome.FAILED, failure, cause = t), storeFailures)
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
            if (backoffUntil != null &&
                backoffUntil > now
            ) {
                return end(SyncFailure.BACKOFF, "under backoff until $backoffUntil")
            }
            storing = false
            val live = served()
            val location =
                ok(client.updateCheck(live?.version)) { return it }
                    ?: return end(null, "no update beside ${live?.sequence}")
            val bytes = ok(client.fetchCrx(location)) { return it }.toByteArray()
            if (bytes.size > RevoktLimits.MAX_CRX_BYTES / 2) {
                warnings += warning("the CRX is ${bytes.size} bytes, above half of ${RevoktLimits.MAX_CRX_BYTES}")
            }
            val read =
                when (val r = store.read(bytes)) {
                    is CrlSetRead.Read -> r
                    is CrlSetRead.Failed -> return end(r.failure.syncFailure, r.detail)
                }
            val sequence = read.file.sequence
            return when (SyncRules.decide(sequence, record.watermarkMillis, live?.sequence)) {
                SyncDecision.ROLLBACK_REFUSED -> end(SyncFailure.ROLLBACK_REFUSED, "Sequence $sequence rolls back")
                SyncDecision.INSTALL -> install(bytes, sequence, noneLoaded = live == null, repair = false)
                SyncDecision.UNCHANGED -> unchanged(checkNotNull(live), bytes)
            }
        }

        /**
         * A verified CRLSet at the live `Sequence`: `UNCHANGED`, whatever its bytes, keeping the stored file. When the
         * pointer does not name the served file as `live` (a flip that failed after the publish, or a pointer that does
         * not read), store.md's re-flip points it there once the file loads, else the heal-install installs the CRX as
         * fetched; both stay `UNCHANGED` and are never pruned after. When `updater.json` is behind the `Sequence`, it is
         * rewritten as the install's would be.
         */
        private fun unchanged(
            live: CrlSetGeneration,
            bytes: ByteArray,
        ): SyncResult {
            storing = true
            val pointer = (store.pointer() as? StoreRead.Found)?.value
            if (pointer?.live == live.name) {
                val behind =
                    (record.watermarkMillis ?: Long.MIN_VALUE) < live.sequence ||
                        (record.sources[sourceId]?.lastVerifiedLastModified ?: Long.MIN_VALUE) < live.sequence
                return end(null, "Sequence ${live.sequence} is live", verifiedAt = live.sequence.takeIf { behind })
            }
            val reflip = (store.load(live.name) as? StoreRead.Found)?.value
            return if (reflip != null) {
                flip(reflip, live.sequence, noneLoaded = false, repair = true, published = false)
            } else {
                install(bytes, live.sequence, noneLoaded = false, repair = true)
            }
        }

        /** store.md's install of the verified CRX [bytes] at [sequence]: the file, its load-back, then [flip]. */
        private fun install(
            bytes: ByteArray,
            sequence: Long,
            noneLoaded: Boolean,
            repair: Boolean,
        ): SyncResult {
            storing = true
            val name = store.putGeneration(bytes)
            val loaded = (store.load(name) as? StoreRead.Found)?.value?.takeIf { it.sequence == sequence }
            if (loaded == null) {
                storeFailures++
                return end(SyncFailure.STORE_FAILED, "$name does not load back")
            }
            return flip(loaded, sequence, noneLoaded, repair, published = true)
        }

        /**
         * Publishes [generation] when [published] (an install; a re-flip's generation is already served), flips the
         * pointer to it with the first other candidate that loads as `previous` (the generation served before, the old
         * `live`, the old `previous`), writes `updater.json` as the install of [sequence], then prunes after an install
         * over a pointer that read with every generation it named loading. A [repair] stays `UNCHANGED`.
         */
        private fun flip(
            generation: CrlSetGeneration,
            sequence: Long,
            noneLoaded: Boolean,
            repair: Boolean,
            published: Boolean,
        ): SyncResult {
            val servedBefore = served()?.name
            val pointerBefore = store.pointer()
            if (pointerBefore is StoreRead.Malformed) storeFailures++
            val pointed = (pointerBefore as? StoreRead.Found)?.value.let { listOfNotNull(it?.live, it?.previous) }
            val loads = pointed.associateWith { (store.load(it) as? StoreRead.Found) != null }
            storeFailures += loads.count { !it.value }
            val previous =
                (listOfNotNull(servedBefore) + pointed).distinct().filter { it != generation.name }.firstOrNull { n ->
                    // A pointed candidate was loaded and counted above; the served one is loaded and counted here.
                    loads[n] ?: (store.load(n) is StoreRead.Found).also { if (!it) storeFailures++ }
                }
            if (published) publish(generation)
            store.point(Pointer(generation.name, previous))
            val updated =
                UpdaterTransitions.after(record, sourceId, null, now, sequence, backoff, noneLoaded = noneLoaded)
            store.writeUpdater(updated, now)
            written = updated
            val outcome = if (repair) SyncOutcome.UNCHANGED else SyncOutcome.INSTALLED
            val installed = if (repair) emptyMap() else mapOf(Dataset.CRLSET to generation.generationId)
            val result = result(outcome, null, installed = installed).also { done = it }
            val prunable = pointerBefore is StoreRead.Found && loads.values.all { it }
            if (prunable && !repair) prune(generation)
            return result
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
                is ClientResult.Failed -> ended(end(result.failure, result.detail, result.cause))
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
            val storeFailure = storing && !isFatal(t)
            if (storeFailure) storeFailures++
            return end(if (storeFailure) SyncFailure.STORE_FAILED else SyncFailure.INTERNAL_ERROR, "the sync threw", t)
        }

        /**
         * Ends a sync that installed nothing: `UNCHANGED` when [failure] is null, else its outcome. `updater.json` is
         * written with the attempt fields, the failure count and the backoff ([UpdaterTransitions.after]), and as the
         * install of [verifiedAt] when given (an `UNCHANGED` whose record was behind the live `Sequence`).
         */
        @Suppress("TooGenericExceptionCaught") // §6.5: the failure path catches every throwable too.
        private fun end(
            failure: SyncFailure?,
            detail: String,
            cause: Throwable? = null,
            verifiedAt: Long? = null,
        ): SyncResult {
            val next =
                UpdaterTransitions.after(
                    record,
                    sourceId,
                    failure,
                    now,
                    signedTimestampMillis = verifiedAt,
                    serverBackoffMillis = backoff.takeIf { failure != SyncFailure.BACKOFF },
                )
            try {
                store.writeUpdater(next, now)
                written = next
            } catch (t: Throwable) {
                restoreInterrupt(t)
                storeFailures++
                logger.safeLog(LogLevel.WARN, "writing ${store.root}/updater.json failed", t)
            }
            val outcome = failure?.outcome ?: SyncOutcome.UNCHANGED
            if (outcome == SyncOutcome.FAILED) logger.safeLog(LogLevel.WARN, "$sourceId: $failure: $detail", cause)
            return result(outcome, failure, cause = cause)
        }

        fun result(
            outcome: SyncOutcome,
            failure: SyncFailure?,
            installed: Map<Dataset, String> = emptyMap(),
            cause: Throwable? = null,
        ): SyncResult =
            SyncResult
                .Builder()
                .outcome(outcome)
                .atMillis(now)
                .installed(installed)
                .sourceId(sourceId)
                .dataset(Dataset.CRLSET.takeIf { failure != null })
                .failure(failure)
                .httpStatus(if (failure == SyncFailure.BACKOFF) null else lastStatus)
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
    }
}
