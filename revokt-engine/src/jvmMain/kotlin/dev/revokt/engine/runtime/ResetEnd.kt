// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreReset
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog

/**
 * How [CrliteRuntime.reset] ended (spec §4 `resetState`): [failure] when it did not reset (a delete threw), which fails
 * the call, and a fatal error it caught ([fatal]), which the binding rethrows once the call is completed.
 */
@RevoktInternalApi
public class ResetEnd internal constructor(
    public val failure: Throwable?,
    public val fatal: Throwable? = null,
)

/**
 * `resetState()`'s delete over [storage] ([StoreReset]): null once every key but `store.version` is gone, else the
 * reset's end. A delete that throws stops it there, part-deleted: one store failure counted on [counters] and logged
 * at `WARN`, and [ResetEnd.failure] set, so nothing is re-run and the live generation is kept; a fatal one is also
 * [ResetEnd.fatal].
 */
@Suppress("TooGenericExceptionCaught") // §5.1: every loader task catches Throwable.
internal fun deleteForReset(
    storage: StorageBackend,
    counters: StatusCounters,
    logger: RevoktLogger,
): ResetEnd? =
    try {
        StoreReset.deleteAll(storage)
        null
    } catch (t: Throwable) {
        restoreInterrupt(t)
        if (isFatal(t)) {
            ResetEnd(t, t)
        } else {
            counters.storeFailures(1)
            logger.safeLog(LogLevel.WARN, "resetState(): a delete threw; the live generation is kept", t)
            ResetEnd(IllegalStateException("resetState() could not delete the store (the cause is logged)", t))
        }
    }

/**
 * `resetState()`'s end when its re-run yielded nothing and did not resolve: logged at `WARN` with [cause], and the call
 * failed with [fatal], else with an `IllegalStateException` over [cause]; the live generation is kept.
 */
internal fun reloadFailed(
    logger: RevoktLogger,
    cause: Throwable?,
    fatal: Throwable?,
): ResetEnd {
    logger.safeLog(LogLevel.WARN, "resetState(): the reload did not resolve; the live generation is kept", cause)
    val failure = IllegalStateException("resetState() could not reload the store (the cause is logged)", cause)
    return ResetEnd(fatal ?: failure, fatal)
}

/** Whether `resetState()`'s re-run, published on this private reference, activated a `CRLITE` generation. */
internal fun SnapshotRef.servesCrlite(): Boolean = snapshot.datasets[Dataset.CRLITE]?.generationId != null

/**
 * The end of `resetState()`'s re-run (spec §4) onto this, the published reference: when [reloaded] holds a generation,
 * every dataset is published as it holds it, in one write, `generationEpoch++`, and each of [owned] (the datasets the
 * store holds, whose files the reset deleted) that [reloaded] does not hold is dropped, and [engine] is cleared after
 * the publish when no `CRLITE` generation is among them; when it holds none, [clear]
 * publishes the empty snapshot (`generationEpoch++`), and only then is [engine] cleared, so a handshake holding the old
 * snapshot still finds data.
 */
@OptIn(RevoktInternalApi::class)
internal fun SnapshotRef.swapIn(
    reloaded: GenerationSnapshot,
    engine: RevocationEngine,
    owned: Set<Dataset>,
    clear: () -> Unit,
) {
    val current = snapshot
    val yielded = reloaded.datasets.filterValues { it.generationId != null }
    if (yielded.isNotEmpty()) {
        // Every dataset as the re-run left it: one that yielded nothing has no generation, its files gone; a stored
        // dataset the re-run did not publish (a seed's ONECRL part gone) is no dataset of the snapshot any more.
        val datasets = current.datasets - owned + reloaded.datasets
        publish(GenerationSnapshot(current.generationEpoch + 1, datasets, reloaded.coverageEndMillis))
        // No CRLite generation published (its part did not load, or its activation's publish was lost): the engine's,
        // whose files are gone, is cleared after the publish, as for a re-run that yielded nothing.
        if (yielded[Dataset.CRLITE] == null) engine.clear()
        return
    }
    clear()
    engine.clear()
}

/**
 * `resetState()`'s private generation reference ([CrliteRuntime.reset]), which the re-run publishes to. The first
 * publish that carries a `CRLITE` generation, `CRLITE`'s install's right after its `activate`, with every other part
 * already written into this reference (onecrl.md §2), is the reset's commit: [swap]ped into the published reference at
 * once ([committed]), so no handshake reads the new engine under the old snapshot, whatever follows.
 */
internal class ResetRef(
    initial: GenerationSnapshot,
    private val swap: (GenerationSnapshot) -> Unit,
) : SnapshotRef(initial) {
    /** The snapshot the commit swapped in; null before it. */
    var committed: GenerationSnapshot? = null
        private set

    override fun publish(next: GenerationSnapshot) {
        super.publish(next)
        if (committed != null || next.datasets[Dataset.CRLITE]?.generationId == null) return
        swap(next)
        committed = next
    }

    /**
     * What the reset settles ([CrliteRuntime.reset]): after the commit, or once `CRLITE` [activated] even when its publish
     * was lost (a fatal coverage getter), whatever the cancellation, the re-run's [recovery], or, when a fatal error in
     * later bookkeeping left none, the store read unresolved; before it, [recovery] only when it resolved, with the
     * `ONECRL` part's read resolved too (not [oneCrlUnresolved]) and not [cancelled] (`close()`'s signal or interrupt),
     * else null: nothing swaps.
     */
    fun settled(
        recovery: Recovery?,
        oneCrlUnresolved: Boolean,
        cancelled: Boolean,
        activated: Boolean,
    ): Recovery? =
        if (committed != null || activated) {
            recovery ?: Recovery(unresolved = true, storeFailures = 0, servedLive = true)
        } else {
            recovery?.takeIf { !it.unresolved && !oneCrlUnresolved && !cancelled }
        }

    /** Swaps in what the re-run published: with no commit, all of it; after one, a later step's own publish, if any. */
    fun swapRest() {
        if (snapshot !== committed) swap(snapshot)
    }
}
