// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevoktLogger
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.engine.seed.SeedLoad
import dev.revokt.engine.walker.afterThrow
import dev.revokt.safeLog

/**
 * The [SyncResult] of `sync()`'s seed re-check with no fetching source (spec §4 `sync`), from how the seed load ended,
 * for [CrliteRuntime]: the load's store failures counted on [counters], and a seed that does not load logged (by the
 * loader, or here) and never kept as a `RevoktState` warning. No source is involved, so no result names one.
 */
internal class SeedRecheck(
    private val counters: LiveCounters,
    private val logger: RevoktLogger,
    /** The first fatal error the loads met, null for none: it stays the result's, whatever a log line throws. */
    private val fatal: Throwable? = null,
) {
    private fun log(
        level: LogLevel,
        message: String,
    ) = afterThrow(fatal) { logger.safeLog(level, message) }

    /** [result] of the `CRLITE` part alone. */
    fun result(
        load: SeedLoad,
        nowMillis: Long,
    ): SyncResult = result(listOf(Dataset.CRLITE to load), nowMillis)

    /**
     * The re-check of each part in [loads], in sync order (`CRLITE`, then `ONECRL`), combined as §7.1 "Datasets in one
     * sync" combines a sync's datasets: `installed` lists every part installed; the outcome, failure and cause are the
     * first `FAILED` part's, with [SyncResult.dataset] naming it, else `INSTALLED` when any part installed, else
     * `UNCHANGED`. Each part:
     * - [SeedLoad.Installed]: installed with the seed's generation id (the loader pruned as a sync install does).
     * - [SeedLoad.Adopted]: installed with the id of the adopted generation the loader served, then pointed to.
     * - [SeedLoad.Skipped]: unchanged (the loader wrote only the attempt, or re-flipped the pointer to the generation
     *   the snapshot serves).
     * - [SeedLoad.Unreadable]: `FAILED` with `SEED_UNREADABLE`; [SeedLoad.Absent] and [SeedLoad.ChannelMismatch] too,
     *   for `CRLITE`, which reports a fault of the whole seed; for another part they add nothing, nor does
     *   [SeedLoad.NoPart] (a `seedFormat` 1 seed has no `ONECRL` part).
     * - [SeedLoad.Failed]: `FAILED` with its failure (a store failure, or the install's own after it published).
     */
    fun result(
        loads: List<Pair<Dataset, SeedLoad>>,
        nowMillis: Long,
    ): SyncResult {
        val failures = loads.sumOf { it.second.storeFailures }
        counters.storeFailures(failures)
        if (failures > 0) log(LogLevel.WARN, "the sync counted $failures store failures")
        val installed = LinkedHashMap<Dataset, String>()
        var failed: SyncResult? = null
        for ((dataset, load) in loads) {
            val failure = part(dataset, load, installed)
            if (failure != null && failed == null) {
                failed = ended(SyncOutcome.FAILED, failure.first, nowMillis, failure.second, dataset)
            }
        }
        return failed?.let { first ->
            SyncResult
                .Builder()
                .outcome(first.outcome)
                .atMillis(nowMillis)
                .installed(installed)
                .dataset(first.dataset)
                .stopReason(first.stopReason)
                .cause(first.cause)
                .build()
        } ?: if (installed.isEmpty()) {
            ended(SyncOutcome.UNCHANGED, null, nowMillis, null, null)
        } else {
            SyncResult
                .Builder()
                .outcome(SyncOutcome.INSTALLED)
                .atMillis(nowMillis)
                .installed(installed)
                .build()
        }
    }

    /** One part's [load] of [dataset] ([result]): its id added to [installed], or its failure and cause, or null. */
    private fun part(
        dataset: Dataset,
        load: SeedLoad,
        installed: MutableMap<Dataset, String>,
    ): Pair<SyncStopReason, Throwable?>? {
        val crlite = dataset == Dataset.CRLITE
        return when (load) {
            is SeedLoad.Installed -> {
                log(LogLevel.INFO, "seed: installed ${load.generationId}")
                installed[dataset] = load.generationId
                null
            }

            is SeedLoad.Adopted -> {
                // The load serves the adopted generation before it flips the pointer (§6.5), so it is live.
                installed[dataset] = load.generationId
                null
            }

            is SeedLoad.Skipped, is SeedLoad.NoPart -> {
                null
            }

            is SeedLoad.Failed -> {
                load.stopReason to load.cause
            }

            is SeedLoad.Unreadable -> {
                SyncStopReason.SEED_UNREADABLE to load.cause
            }

            is SeedLoad.Absent -> {
                if (crlite) log(LogLevel.WARN, "${WarningCode.SEED_UNREADABLE}: $ABSENT")
                (SyncStopReason.SEED_UNREADABLE to null).takeIf { crlite }
            }

            is SeedLoad.ChannelMismatch -> {
                if (crlite) {
                    log(
                        LogLevel.WARN,
                        "${WarningCode.SEED_UNREADABLE}: ${WarningCode.SEED_CHANNEL_MISMATCH}: the seed is " +
                            "for ${load.seedChannel}, not the configured channel (spec §4, §6.5)",
                    )
                }
                (SyncStopReason.SEED_UNREADABLE to null).takeIf { crlite }
            }
        }
    }

    private fun ended(
        outcome: SyncOutcome,
        stopReason: SyncStopReason?,
        nowMillis: Long,
        cause: Throwable?,
        dataset: Dataset?,
    ): SyncResult =
        SyncResult
            .Builder()
            .outcome(outcome)
            .atMillis(nowMillis)
            .dataset(dataset)
            .stopReason(stopReason)
            .cause(cause)
            .build()

    private companion object {
        const val ABSENT = "the seed source opened no archive"
    }
}
