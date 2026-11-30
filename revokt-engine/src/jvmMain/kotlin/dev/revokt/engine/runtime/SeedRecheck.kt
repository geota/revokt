// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevocationEngine
import dev.revokt.RevoktLogger
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.WarningCode
import dev.revokt.engine.seed.SeedLoad
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.update.StoredServe
import dev.revokt.engine.update.serveStored
import dev.revokt.safeLog

/**
 * The [SyncResult] of `sync()`'s seed re-check with no fetching source (spec §4 `sync`), from how the seed load ended,
 * for [CrliteRuntime]: the load's store failures counted on [counters], and a seed that does not load logged (by the
 * loader, or here) and never kept as a `RevoktState` warning. No source is involved, so no result names one.
 */
internal class SeedRecheck(
    private val store: StoreLayout,
    private val engine: RevocationEngine,
    private val snapshot: SnapshotRef,
    private val counters: StatusCounters,
    private val logger: RevoktLogger,
) {
    /**
     * - [SeedLoad.Installed]: `INSTALLED` with the seed's generation id (the loader pruned as a sync install does).
     * - [SeedLoad.Adopted]: the adopted generation served ([adopted]).
     * - [SeedLoad.Skipped]: `UNCHANGED` (the loader wrote only the attempt).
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
                adopted(load.name, nowMillis)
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

    /**
     * Rule (b)'s adoption: the pointer now names the stored generation [name] alone, which is served as the start task
     * serves a pointed one ([serveStored]: Load, `prepare`, `activate`, publish), `INSTALLED` with its id, and never
     * pruned to. A load that fails is one store failure and `FAILED`: `ENGINE_FAILED` when the engine refused it, else
     * `STORE_FAILED`; the engine keeps what it served.
     */
    private fun adopted(
        name: String,
        nowMillis: Long,
    ): SyncResult {
        // The re-check runs only with no fetching source, so the served seed's STALE gate is open at once (§8).
        return when (val served = serveStored(name, engine, store, snapshot, false, nowMillis, logger)) {
            is StoredServe.Served -> {
                logger.safeLog(LogLevel.INFO, "${store.root}: served the adopted generation ${served.generationId}")
                installed(served.generationId, nowMillis)
            }

            is StoredServe.Failed -> {
                counters.storeFailures(1)
                logger.safeLog(LogLevel.WARN, "${store.root}: the adopted generation $name does not load: $served")
                val failure = if (served.cause != null) SyncFailure.ENGINE_FAILED else SyncFailure.STORE_FAILED
                ended(SyncOutcome.FAILED, failure, nowMillis, served.cause)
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
