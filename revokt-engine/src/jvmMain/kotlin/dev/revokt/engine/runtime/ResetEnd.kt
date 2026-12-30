// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.PreparedGeneration
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreReset
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.walker.firstFatal
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog

/**
 * How [CrliteRuntime.reset] ended (spec §4 `resetStoredData`): [failure] when it did not reset (a delete threw), which fails
 * the call, and a fatal error it caught ([fatal]), which the binding rethrows once the call is completed.
 */
@RevoktInternalApi
public class ResetEnd internal constructor(
    public val failure: Throwable?,
    public val fatal: Throwable? = null,
)

/**
 * `resetStoredData()`'s delete over [storage] ([StoreReset]): null once every key but `store.version` is gone, else the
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
            logger.safeLog(LogLevel.WARN, "resetStoredData(): a delete threw; the live generation is kept", t)
            ResetEnd(IllegalStateException("resetStoredData() could not delete the store (the cause is logged)", t))
        }
    }

/**
 * `resetStoredData()`'s end when its re-run yielded nothing and did not resolve: logged at `WARN` with [cause], and the call
 * failed with [fatal], else with an `IllegalStateException` over [cause]; the live generation is kept.
 */
internal fun reloadFailed(
    logger: RevoktLogger,
    cause: Throwable?,
    fatal: Throwable?,
): ResetEnd {
    val first =
        firstFatal(fatal) {
            logger.safeLog(
                LogLevel.WARN,
                "resetStoredData(): the reload did not resolve; the live generation is kept",
                cause,
            )
        }
    val failure = IllegalStateException("resetStoredData() could not reload the store (the cause is logged)", cause)
    return ResetEnd(first ?: failure, first)
}

/**
 * `resetStoredData()`'s end when a swap into the published reference threw ([ResetRef.swapFailure]): logged at `WARN`, and
 * the call failed with [fatal], else with an `IllegalStateException` over [cause], whether or not handshakes read the
 * new snapshot by then.
 */
private fun swapFailed(
    logger: RevoktLogger,
    cause: Throwable,
    fatal: Throwable?,
): ResetEnd {
    val first =
        firstFatal(
            fatal,
        ) { logger.safeLog(LogLevel.WARN, "resetStoredData(): publishing the reloaded store threw", cause) }
    val failure =
        IllegalStateException("resetStoredData() could not publish the reloaded store (the cause is logged)", cause)
    return ResetEnd(first ?: failure, first)
}

/**
 * The end of `resetStoredData()`'s re-run (spec §4) onto this, the published reference, in one write, `generationEpoch++`:
 * when [reloaded] holds a generation, every dataset as it holds it, and each of [owned] (the datasets the store holds,
 * whose files the reset deleted) that it does not hold dropped; when it holds none, the empty snapshot, which [clear]
 * publishes. A handshake that read the old snapshot finishes on the `CRLITE` generation it holds.
 */
internal fun SnapshotRef.swapIn(
    reloaded: GenerationSnapshot,
    owned: Set<Dataset>,
    clear: () -> Unit,
) {
    val current = snapshot
    if (reloaded.datasets.values.none { it.generationId != null }) return clear()
    // Every dataset as the re-run left it: one that yielded nothing has no generation, its files gone; a stored
    // dataset the re-run did not publish (a seed's ONECRL part gone) is no dataset of the snapshot any more.
    publish(GenerationSnapshot(current.generationEpoch + 1, current.datasets - owned + reloaded.datasets))
}

/**
 * `resetStoredData()`'s private generation reference ([CrliteRuntime.reset]), which the re-run publishes to: a staging area,
 * so what only it holds is served to nobody. A publish that brings a new `CRLITE` generation (`CRLITE`'s install's,
 * before its pointer flip, with every other part already written into this reference, onecrl.md §2) is [swap]ped into
 * [public], the published reference, at once: that swap is the reset's commit ([committed]).
 */
internal class ResetRef(
    initial: GenerationSnapshot,
    private val public: SnapshotRef,
    private val swap: (GenerationSnapshot) -> Unit,
) : SnapshotRef(initial) {
    /** The staged snapshot whose swap handshakes can read, even when that swap then threw; null before one. */
    var committed: GenerationSnapshot? = null
        private set

    /** What the first swap that threw threw, before or after handshakes could read it: the reset's failure. */
    var swapFailure: Throwable? = null
        private set

    @OptIn(RevoktInternalApi::class)
    override fun exposes(prepared: PreparedGeneration): Boolean = public.exposes(prepared)

    override fun publish(next: GenerationSnapshot) {
        super.publish(next)
        // What this reference now holds, [carry] applied, not [next].
        val staged = snapshot
        if (staged.crlite != null && staged.crlite !== committed?.crlite) commit(staged)
    }

    /** Swaps [staged] into [public]; a throw is recorded, and propagates to the install, which fails with it. */
    @Suppress("TooGenericExceptionCaught") // Recorded and rethrown.
    private fun commit(staged: GenerationSnapshot) {
        val before = public.snapshot
        try {
            swap(staged)
        } catch (t: Throwable) {
            if (swapFailure == null) swapFailure = t
            throw t
        } finally {
            // Read off the reference: the swap can throw on either side of its write.
            if (public.snapshot !== before) committed = staged
        }
    }

    /**
     * The first fatal error the reset met, null for none: [swapFailure]'s, since a swap runs only while none was met,
     * then [read]'s, latched before it escapes, then the first of [later].
     */
    fun firstMet(
        read: Throwable?,
        vararg later: Throwable?,
    ): Throwable? = listOfNotNull(swapFailure, read, *later).firstOrNull(::isFatal)

    /**
     * What the reset settles ([CrliteRuntime.reset]): after the commit, whatever the cancellation, the re-run's
     * [recovery], or, when a fatal error in later bookkeeping left none, the store read unresolved; before it,
     * [recovery] only when no swap threw and it resolved, with the `ONECRL` part's read resolved too (not
     * [oneCrlUnresolved]) and not [cancelled] (`close()`'s signal or interrupt), else null: nothing swaps.
     */
    fun settled(
        recovery: Recovery?,
        oneCrlUnresolved: Boolean,
        cancelled: Boolean,
    ): Recovery? =
        if (committed != null) {
            recovery ?: Recovery(unresolved = true, storeFailures = 0, servedLive = true)
        } else {
            recovery?.takeIf { swapFailure == null && !it.unresolved && !oneCrlUnresolved && !cancelled }
        }

    /**
     * The reset's end once [settled] decided and [swapRest] ran: failed with a swap's throw whenever one threw, or with
     * [cause] when nothing committed; else [seen] alone, the first fatal error the re-run met, null for a success.
     */
    fun end(
        logger: RevoktLogger,
        cause: Throwable?,
        seen: Throwable?,
    ): ResetEnd {
        val broken = swapFailure
        return when {
            broken != null -> swapFailed(logger, broken, seen ?: broken.takeIf(::isFatal))
            committed == null -> reloadFailed(logger, cause, seen)
            else -> ResetEnd(seen, seen)
        }
    }

    /**
     * Swaps in what the re-run published: with no commit, all of it; after one, a later step's own publish, if any. A
     * throw is left in [swapFailure].
     */
    @Suppress("TooGenericExceptionCaught") // §5.1: every loader task catches Throwable.
    fun swapRest() {
        if (snapshot === committed) return
        try {
            commit(snapshot)
        } catch (t: Throwable) {
            restoreInterrupt(t)
        }
    }
}
