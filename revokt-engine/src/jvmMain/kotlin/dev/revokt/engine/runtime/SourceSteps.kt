// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.ChromeCrlSet
import dev.revokt.Dataset
import dev.revokt.HttpFetcher
import dev.revokt.LogLevel
import dev.revokt.RevoktLogger
import dev.revokt.SignatureVerifier
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.engine.crlset.CrlSetClient
import dev.revokt.engine.crlset.CrlSetStore
import dev.revokt.engine.crlset.CrlSetSync
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.PollSchedule
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlin.random.Random

/**
 * The CRLSet source's part of a sync step (crlset.md, B168): its [CrlSetSync.syncOnce] at [nowMillis], its result
 * logged and its store failures counted on [counters], and its next sync from its own `updater.json` ([PollSchedule]);
 * while its store read stays unresolved, the failure backoff of its own consecutive re-reads (§5.1: 15 min doubled up
 * to 6 h). A throw is logged and retried in 15 min: the sync's own result when it ended before the throw (logging or
 * scheduling, as spec §4 keeps a completed sync's result), else `FAILED` with `INTERNAL_ERROR`; a fatal one is returned
 * on [CrliteRuntime.SyncStep.fatal].
 */
@Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable.
internal fun crlSetStep(
    sync: CrlSetSync,
    nowMillis: Long,
    random: Random,
    logger: RevoktLogger,
    counters: StatusCounters,
): CrliteRuntime.SyncStep {
    var ended: SyncResult? = null
    return try {
        val run = sync.syncOnce(nowMillis)
        val result = run.result.also { ended = it }
        counters.storeFailures(run.storeFailures)
        if (result.outcome == SyncOutcome.INSTALLED) {
            logger.safeLog(LogLevel.INFO, "${result.sourceId}: installed ${result.installed.values.joinToString()}")
        }
        for (w in result.warnings) logger.safeLog(LogLevel.WARN, "${w.code}: ${w.message}")
        val next =
            if (sync.unresolved) {
                PollSchedule.unresolvedRetryAtMillis(nowMillis, sync.unresolvedReReads)
            } else {
                PollSchedule.nextAtMillis(run, sync.sourceId, nowMillis, random)
            }
        // A fatal error of the store re-read is rethrown by the loader once it has scheduled the next sync (spec §5.1).
        CrliteRuntime.SyncStep(result, next, sync.takeFatal())
    } catch (t: Throwable) {
        restoreInterrupt(t)
        // A fatal re-read error this attempt recorded is this step's, never a later one's.
        val recorded = sync.takeFatal()
        val fatal = isFatal(t)
        logger.safeLog(LogLevel.ERROR, "${sync.sourceId}: the CRLSet sync threw", t)
        val result =
            ended ?: SyncResult
                .Builder()
                .outcome(SyncOutcome.FAILED)
                .atMillis(nowMillis)
                .sourceId(sync.sourceId)
                .dataset(Dataset.CRLSET)
                .failure(SyncFailure.INTERNAL_ERROR)
                .cause(t)
                .build()
        CrliteRuntime.SyncStep(result, PollSchedule.retryAtMillis(nowMillis), t.takeIf { fatal } ?: recorded)
    }
}

/**
 * One sync step of two sources, [first] (Remote Settings, or the seed re-check) then [second] (the CRLSet), as spec
 * §7.1 merges the datasets of one sync (B168): the outcome, `failure`, `dataset`, `sourceId`, `httpStatus` and `cause`
 * of the first `FAILED` result, else the first `SKIPPED`, else the first `INSTALLED`, each exactly as that result has
 * them, nulls included (a source that stopped before any request has no status, whatever the other answered; an
 * install's status is its own, not a later 204's); `UNCHANGED` otherwise, the first's, with the last response's status
 * (crlset.md "The update check", B168). `installed` is
 * both maps, and the warnings both lists. The next sync is the earlier of the two times (a null one, the seed
 * re-check's, polls nothing), and a fatal error either returned is kept.
 */
internal fun mergeSteps(
    first: CrliteRuntime.SyncStep,
    second: CrliteRuntime.SyncStep,
): CrliteRuntime.SyncStep {
    val results = listOf(first.result, second.result)
    val installed = results.flatMap { it.installed.entries }.associate { it.key to it.value }
    val from =
        results.firstOrNull { it.outcome == SyncOutcome.FAILED }
            ?: results.firstOrNull { it.outcome == SyncOutcome.SKIPPED }
            ?: results.firstOrNull { it.outcome == SyncOutcome.INSTALLED }
    val outcome = from?.outcome ?: SyncOutcome.UNCHANGED
    val status = if (from != null) from.httpStatus else results.lastOrNull { it.httpStatus != null }?.httpStatus
    val result =
        SyncResult
            .Builder()
            .outcome(outcome)
            .atMillis(first.result.atMillis)
            .installed(installed)
            .sourceId((from ?: first.result).sourceId)
            .dataset(from?.dataset)
            .failure(from?.failure)
            .httpStatus(status)
            .cause(from?.cause)
            .warnings(results.flatMap { it.warnings })
            .build()
    val next = listOfNotNull(first.nextAtMillis, second.nextAtMillis).minOrNull()
    return CrliteRuntime.SyncStep(result, next, first.fatal ?: second.fatal)
}

/** The CRLSet source's sync over [source], built when the runtime has its generation reference and storage. */
@Suppress("LongParameterList") // The parts of the runtime the CRLSet syncs with.
internal fun crlSetSyncOf(
    source: ChromeCrlSet,
    http: HttpFetcher,
    io: CoroutineDispatcher,
    caps: CrliteRuntime.FetchCaps,
    verifier: SignatureVerifier,
    logger: RevoktLogger,
): (SnapshotRef, StorageBackend, () -> Boolean) -> CrlSetSync =
    { ref, backend, cancelled ->
        val client = CrlSetClient(source, http, io, caps.maxCrxBytes, caps.maxJsonBytes, closed = cancelled)
        CrlSetSync(client, CrlSetStore(backend, source, verifier, caps.maxCrxBytes), ref, logger, cancelled)
    }

/** [others] and then `CRLSET` when the CRLSet source is configured: the datasets beside `CRLITE` in the snapshot. */
internal fun crlSetDatasets(
    others: List<Dataset>,
    sync: CrlSetSync?,
): List<Dataset> = others + listOfNotNull(Dataset.CRLSET.takeIf { sync != null })

/**
 * A sync step with the CRLSet source (B168): [primary] (the Remote Settings sync or the seed re-check) alone when there
 * is no [crlSet] source; else, when [hasPrimary], it and then the CRLSet's [step], merged ([mergeSteps]), and the
 * CRLSet's alone otherwise. A fatal error in [primary], or the loader's cancellation ([cancelled]: `close()`'s lifecycle
 * signal, spec §5.1), skips the CRLSet: no request of it starts, and the first source's result stands.
 */
internal inline fun withCrlSet(
    crlSet: CrlSetSync?,
    hasPrimary: Boolean,
    cancelled: () -> Boolean,
    primary: () -> CrliteRuntime.SyncStep,
    step: (CrlSetSync) -> CrliteRuntime.SyncStep,
): CrliteRuntime.SyncStep {
    if (crlSet == null) return primary()
    val first = if (hasPrimary) primary() else return step(crlSet)
    return if (first.fatal != null || cancelled()) first else mergeSteps(first, step(crlSet))
}

/** A result for a sync step that ended before a source's sync ran, or after it threw. */
internal fun stepResult(
    outcome: SyncOutcome,
    failure: SyncFailure?,
    nowMillis: Long,
    cause: Throwable?,
    sourceId: String?,
): SyncResult =
    SyncResult
        .Builder()
        .outcome(outcome)
        .atMillis(nowMillis)
        .sourceId(sourceId)
        .failure(failure)
        .cause(cause)
        .build()

/**
 * Opens the live seed generation's `STALE` gate (spec §8: "until a sync attempt has completed since the seed was
 * installed", `datasetLastAttemptAtMillis ≥ seedInstalledAtMillis`, both in [record], which the sync wrote; null when
 * it wrote none, which is no attempt): published again with the gate open and `generationEpoch++`.
 */
internal fun SnapshotRef.openSeedGate(record: UpdaterRecord?) {
    val attempt = record?.datasetLastAttemptAtMillis ?: return
    val current = snapshot
    val live = current.datasets[Dataset.CRLITE] ?: return
    if (live.generationId == null || !live.fromSeed || live.staleGateOpen) return
    if (attempt < (record.seedInstalledAtMillis ?: Long.MIN_VALUE)) return
    publish(
        GenerationSnapshot(
            current.generationEpoch + 1,
            current.datasets + (Dataset.CRLITE to live.copy(staleGateOpen = true)),
            current.coverageEndMillis,
        ),
    )
}
