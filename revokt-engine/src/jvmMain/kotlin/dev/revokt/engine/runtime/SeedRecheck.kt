// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevoktLogger
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.WarningCode
import dev.revokt.engine.seed.SeedLoad
import dev.revokt.safeLog

/**
 * The [SyncResult] of `sync()`'s seed re-check with no fetching source (spec §4 `sync`), from how the seed load ended,
 * for [CrliteRuntime]: the load's store failures counted on [counters], and a seed that does not load logged (by the
 * loader, or here) and never kept as a `RevoktState` warning. No source is involved, so no result names one.
 */
internal class SeedRecheck(
    private val counters: StatusCounters,
    private val logger: RevoktLogger,
) {
    /**
     * - [SeedLoad.Installed]: `INSTALLED` with the seed's generation id (the loader pruned as a sync install does).
     * - [SeedLoad.Adopted]: `INSTALLED` with the id of the adopted generation the loader served, then pointed to.
     * - [SeedLoad.Skipped]: `UNCHANGED` (the loader wrote only the attempt, or re-flipped the pointer to the generation
     *   the engine serves).
     * - [SeedLoad.Unreadable], [SeedLoad.Absent], [SeedLoad.ChannelMismatch]: `FAILED` with `SEED_UNREADABLE`.
     * - [SeedLoad.Failed]: `FAILED` with its failure (a store failure, or the install's own after `activate`).
     */
    fun result(
        load: SeedLoad,
        nowMillis: Long,
    ): SyncResult {
        counters.storeFailures(load.storeFailures)
        val failures = load.storeFailures
        if (failures > 0) logger.safeLog(LogLevel.WARN, "the sync counted $failures store failures")
        return when (load) {
            is SeedLoad.Installed -> {
                logger.safeLog(LogLevel.INFO, "seed: installed ${load.generationId}")
                installed(load.generationId, nowMillis)
            }

            is SeedLoad.Adopted -> {
                // The re-check serves the adopted generation before it flips the pointer (§6.5), so it is live.
                installed(checkNotNull(load.generationId) { "the re-check serves what it adopts" }, nowMillis)
            }

            is SeedLoad.Skipped -> {
                ended(SyncOutcome.UNCHANGED, null, nowMillis, null)
            }

            is SeedLoad.Failed -> {
                ended(SyncOutcome.FAILED, load.failure, nowMillis, load.cause)
            }

            is SeedLoad.Unreadable -> {
                ended(SyncOutcome.FAILED, SyncFailure.SEED_UNREADABLE, nowMillis, load.cause)
            }

            is SeedLoad.Absent -> {
                logger.safeLog(LogLevel.WARN, "${WarningCode.SEED_UNREADABLE}: the seed source opened no archive")
                ended(SyncOutcome.FAILED, SyncFailure.SEED_UNREADABLE, nowMillis, null)
            }

            is SeedLoad.ChannelMismatch -> {
                logger.safeLog(
                    LogLevel.WARN,
                    "${WarningCode.SEED_UNREADABLE}: ${WarningCode.SEED_CHANNEL_MISMATCH}: the seed is for " +
                        "${load.seedChannel}, not the configured channel (spec §4, §6.5)",
                )
                ended(SyncOutcome.FAILED, SyncFailure.SEED_UNREADABLE, nowMillis, null)
            }
        }
    }

    private fun installed(
        generationId: String,
        nowMillis: Long,
    ): SyncResult =
        SyncResult
            .Builder()
            .outcome(SyncOutcome.INSTALLED)
            .atMillis(nowMillis)
            .installed(mapOf(Dataset.CRLITE to generationId))
            .build()

    private fun ended(
        outcome: SyncOutcome,
        failure: SyncFailure?,
        nowMillis: Long,
        cause: Throwable?,
    ): SyncResult =
        SyncResult
            .Builder()
            .outcome(outcome)
            .atMillis(nowMillis)
            .failure(failure)
            .cause(cause)
            .build()
}
