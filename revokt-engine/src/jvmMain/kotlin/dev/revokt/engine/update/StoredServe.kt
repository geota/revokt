// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.engine.generation.CrliteHandle
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.afterThrow
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog

/** How [serveStored] ended: [Served], or [Failed] at a load or an engine step, which the caller counts once. */
internal sealed interface StoredServe {
    /**
     * The generation file [name] is published as [generationId]: [generation], as Load read it,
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
        /** Throws [cause] when it is fatal: the engine's error, never a refused generation to go on from. */
        fun throwFatal() {
            cause?.let { if (isFatal(it)) throw it }
        }

        override fun toString(): String = "Failed($detail)"
    }
}

/**
 * Serves the stored generation file [name] (spec §5.1 "one loader task", §6.5 crash recovery): Load, steps 1 to 4, then
 * `engine.prepare` → the generation's coverage end → publish the snapshot that holds it (`generationEpoch++`), under
 * its file name. Nothing is written to the store. A seed's generation is published `fromSeed`, with its stored
 * `seedFormat`, and its §8 `STALE` gate read from `updater.json` (open with no [fetchingSource], or once
 * `datasetLastAttemptAtMillis ≥ seedInstalledAtMillis`). A failure leaves the snapshot as it was; a throw from the
 * store's reads propagates, since the caller tells a read that threw from one that found nothing (§7.1). Every
 * throwable of `prepare` is caught, a fatal one logged and returned as the failure's cause, for the caller to stop on; a
 * fatal error of the coverage getter, or a throw of the publish, propagates as itself, never as a refused generation.
 * [cancelled] is read just before the publish (a rule (b) adoption's commit boundary, spec §5.1 outcome (i)): true
 * fails with [InstallCancelled], nothing published. The prepared generation is closed on every end but one that leaves
 * handshakes able to read it ([SnapshotRef.exposes]).
 */
@OptIn(RevoktInternalApi::class)
@Suppress("LongParameterList", "TooGenericExceptionCaught") // Its inputs; a publish that throws closes the candidate.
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
    // it is refused before the engine sees it, leaving the snapshot as it was.
    if (file.dataset in PATH_LAYER_RULES) {
        return StoredServe.Failed("${file.dataset} is an L1/L2 dataset: serving $name needs its path evidence")
    }
    // §3.2, §6.5: an engine that no longer lists a stored filter's format is never offered it, as at the install.
    val unlisted = loaded.formats - engine.formats
    if (unlisted.isNotEmpty()) {
        return StoredServe.Failed("$name holds a filter in a format the engine does not list: $unlisted")
    }
    val fromSeed = file.freshness == Freshness.SEED_SIGNED_TIME
    val record = (store.updater(nowMillis) as? StoreRead.Found)?.value?.record
    val gateOpen = !fromSeed || !fetchingSource || attemptedSinceSeed(record)
    val prepared =
        try {
            engine.prepare(loaded.files)
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t)) logger.safeLog(LogLevel.ERROR, "${store.root}: the engine failed on $name", t)
            return StoredServe.Failed("the engine refused $name: $t", t)
        }

    fun publish(): StoredServe {
        if (prepared.generationId != generation.generationId) {
            val wrong = IllegalStateException("the engine prepared ${prepared.generationId}")
            return StoredServe.Failed("the engine refused $name: $wrong", wrong)
        }
        val handle = CrliteHandle.of(prepared)
        if (cancelled()) return StoredServe.Failed("cancelled before publishing $name", InstallCancelled())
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
                crlite = handle,
            )
        snapshot.publish(GenerationSnapshot(current.generationEpoch + 1, current.datasets + (file.dataset to served)))
        return StoredServe.Served(name, generation.generationId, generation.timestampMillis, generation)
    }
    val end =
        try {
            publish()
        } catch (t: Throwable) {
            prepared.discardUnlessExposed(snapshot, t)
            throw t
        }
    if (end is StoredServe.Failed) prepared.discardUnlessExposed(snapshot)
    return end
}

/** Whether [record] names an attempt at or after the seed's install, which opens a seed's §8 `STALE` gate. */
private fun attemptedSinceSeed(record: UpdaterRecord?): Boolean =
    (record?.datasetLastAttemptAtMillis ?: Long.MIN_VALUE) >= (record?.seedInstalledAtMillis ?: Long.MAX_VALUE)

/**
 * Closes this generation unless handshakes can read it through [snapshot] ([SnapshotRef.exposes]). A fatal error of the
 * close propagates, except [after] an earlier fatal one, which stays the first; any other throw is dropped.
 */
@OptIn(RevoktInternalApi::class)
@Suppress("TooGenericExceptionCaught") // An injected engine's close.
internal fun PreparedGeneration.discardUnlessExposed(
    snapshot: SnapshotRef,
    after: Throwable? = null,
) {
    if (snapshot.exposes(this)) return
    afterThrow(after) {
        try {
            close()
        } catch (t: Throwable) {
            absorb(t)
        }
    }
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
        ),
    )
    return StoredServe.Served(name, stored.generationId, stored.timestampMillis, stored)
}
