// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog

/** How [serveStored] ended: [Served], or [Failed] at a load or an engine step, which the caller counts once. */
internal sealed interface StoredServe {
    /**
     * The generation file [name] is live in the engine and published as [generationId]: [generation], as Load read it,
     * so a caller that writes after the publish reads nothing again.
     */
    class Served(
        val name: String,
        val generationId: String,
        val timestampMillis: Long,
        val generation: StoredGeneration,
    ) : StoredServe

    class Failed(
        val detail: String,
        val cause: Throwable? = null,
    ) : StoredServe {
        override fun toString(): String = "Failed($detail)"
    }
}

/**
 * Serves the stored generation file [name] (spec §5.1 "one loader task", §6.5 crash recovery): Load, steps 1 to 4, then
 * `engine.prepare` → `engine.activate` → publish the snapshot (`generationEpoch++`), under its file name. Nothing is
 * written to the store. A seed's generation is published `fromSeed`, with its stored `seedFormat`, and its §8 `STALE`
 * gate read from `updater.json` (open with no [fetchingSource], or once `datasetLastAttemptAtMillis ≥
 * seedInstalledAtMillis`). A failure leaves the engine and the snapshot as they were; a throw from the store's reads
 * propagates, since the caller tells a read that threw from one that found nothing (§7.1). Every other throwable from the
 * engine is caught, an `OutOfMemoryError` included, so nothing escapes the loader. [cancelled] is read between `prepare`
 * and `activate` (a rule (b) adoption's commit boundary, spec §5.1 outcome (i)): true closes the prepared generation and
 * fails with [InstallCancelled], nothing activated.
 */
@OptIn(RevoktInternalApi::class)
@Suppress("LongParameterList", "TooGenericExceptionCaught") // Its inputs; an engine getter that throws (§3.2).
internal fun serveStored(
    name: String,
    engine: RevocationEngine,
    store: StoreLayout,
    snapshot: SnapshotRef,
    fetchingSource: Boolean,
    nowMillis: Long,
    logger: RevoktLogger,
    cancelled: () -> Boolean = { false },
): StoredServe {
    val loaded =
        when (val load = store.load(name)) {
            is GenerationLoad.Failed -> return StoredServe.Failed(load.detail)
            is GenerationLoad.Loaded -> load.value
        }
    val generation = loaded.generation
    val file = generation.file
    // An L1/L2 generation is served with the PathEvidence its own handler builds (onecrl.md §4); there is none here, so
    // it is refused before the engine sees it, leaving the engine and the snapshot as they were.
    if (file.dataset in PATH_LAYER_RULES) {
        return StoredServe.Failed("${file.dataset} is an L1/L2 dataset: serving $name needs its path evidence")
    }
    val fromSeed = file.freshness == Freshness.SEED_SIGNED_TIME
    val record = (store.updater(nowMillis) as? StoreRead.Found)?.value?.record
    val gateOpen =
        !fromSeed || !fetchingSource ||
            (record?.datasetLastAttemptAtMillis ?: Long.MIN_VALUE) >= (record?.seedInstalledAtMillis ?: Long.MAX_VALUE)
    activate(name, loaded, engine, cancelled) { t ->
        if (isFatal(t)) logger.safeLog(LogLevel.ERROR, "${store.root}: the engine failed on $name", t)
    }?.let { return it }
    val current = snapshot.snapshot
    val served =
        DatasetGeneration(
            generationId = generation.generationId,
            freshness = file.freshness,
            fromSeed = fromSeed,
            sourceTimestampMillis = generation.timestampMillis,
            seedFormat = file.seedFormat,
            pending = false,
            staleGateOpen = gateOpen,
            generationFile = name,
        )
    val coverageEnd =
        try {
            engine.coverageEndMillis
        } catch (t: Throwable) {
            absorb(t)
            null
        }
    snapshot.publish(
        GenerationSnapshot(current.generationEpoch + 1, current.datasets + (file.dataset to served), coverageEnd),
    )
    return StoredServe.Served(name, generation.generationId, generation.timestampMillis, generation)
}

/**
 * [loaded] prepared and activated as [name] in [engine], or how that failed, the engine left as it was: a throw of
 * either step ([failed] is told it first), or [cancelled] true between them ([InstallCancelled]). A prepared generation
 * that is not activated is closed.
 */
@OptIn(RevoktInternalApi::class)
@Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable from the engine.
private inline fun activate(
    name: String,
    loaded: LoadedGeneration,
    engine: RevocationEngine,
    cancelled: () -> Boolean,
    failed: (Throwable) -> Unit,
): StoredServe.Failed? {
    var prepared: PreparedGeneration? = null
    val failure =
        try {
            val p = engine.prepare(loaded.files).also { prepared = it }
            if (cancelled()) {
                InstallCancelled()
            } else {
                engine.activate(p)
                return null
            }
        } catch (t: Throwable) {
            restoreInterrupt(t)
            failed(t)
            t
        }
    try {
        prepared?.close()
    } catch (c: Throwable) {
        absorb(c)
    }
    if (failure is InstallCancelled) return StoredServe.Failed("cancelled before activating $name", failure)
    return StoredServe.Failed("the engine refused $name: $failure", failure)
}

/**
 * Serves the stored generation file [name] of a dataset whose generation is its records alone (`ONECRL`, onecrl.md §2):
 * Load's steps 1 and 2 ([stored]), then [serve], the handler's steps 3 and 4 and what the snapshot publishes, then the
 * publish (`generationEpoch++`). Nothing is written to the store. A file that does not load or serve is [StoredServe.Failed]
 * and leaves the snapshot as it was; a throw from the store's reads, or from [serve], propagates to the caller.
 * [cancelled], read just before the publish, fails it with [InstallCancelled], nothing published.
 */
internal fun publishStored(
    name: String,
    store: StoreLayout,
    snapshot: SnapshotRef,
    cancelled: () -> Boolean = { false },
    serve: (StoredGeneration) -> DatasetGeneration?,
): StoredServe {
    val stored =
        when (val read = store.stored(name)) {
            is StoreRead.Found -> read.value
            else -> return StoredServe.Failed("$name does not read ($read)")
        }
    val generation = serve(stored) ?: return StoredServe.Failed("$name does not serve")
    if (cancelled()) return StoredServe.Failed("cancelled before publishing $name", InstallCancelled())
    val current = snapshot.snapshot
    snapshot.publish(
        GenerationSnapshot(
            current.generationEpoch + 1,
            current.datasets + (stored.file.dataset to generation),
            current.coverageEndMillis,
        ),
    )
    return StoredServe.Served(name, stored.generationId, stored.timestampMillis, stored)
}
