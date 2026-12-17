// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.preload.PreloadIndex
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.absorb
import dev.revokt.safeLog

/**
 * Which preload set the candidate indexes hold (spec §7.4 "The preload set"): [published], the publication of the
 * `INTERMEDIATES` generation the generation reference serves. One per `Revokt`. `@RevoktInternalApi`: the binding's
 * plumbing.
 *
 * - **Prepare, then commit.** [beforePublish] runs before each publish of the generation reference
 *   (`SnapshotRef.beforePublish`). The binding's [prepare] builds every index's replacement and returns the commit,
 *   which only assigns them; [published] and the indexes change together under [lock], or not at all. A throw while
 *   preparing changes nothing and aborts the publish, so an install fails before its pointer flip and a load serves
 *   nothing: every reader keeps the previous set, and a retry prepares again. The candidates were built at load
 *   (Load's step 4), so preparing parses nothing.
 * - **A new set** is committed before the generation is served: the state, readiness and a handshake that read the
 *   generation find every index holding its set, and an evaluation that read its index before holds the previous set,
 *   which it reports.
 * - **No set served** (a reset that left none) is committed after the generation reference stops serving the previous
 *   generation: until then every index still holds it, as the reference still serves it.
 * - **The same generation again** (an `UNCHANGED` poll, a reload) commits nothing: its metadata becomes the held
 *   publication's latest ([PreloadIndex.latest]).
 * - **An index built meanwhile** takes [holding] under [lock], so none is left holding a replaced set.
 */
@RevoktInternalApi
public class PreloadPublication internal constructor(
    private val logger: RevoktLogger,
) {
    /** Guards [published] and every index's commit, so a commit and a new index never interleave. */
    public val lock: Any = Any()

    /** The published set, null when none; written under [lock] only, read by any thread. */
    @Volatile
    public var published: PreloadIndex? = null
        private set

    /**
     * Prepares every index's replacement holding the set given and returns the commit that assigns them, allocating
     * nothing; called under [lock]. Null: no index to republish (the binding off its loader: `close()`'s final clear).
     * The binding's, set before any publish.
     */
    @Volatile
    public var prepare: (PreloadIndex?) -> (() -> Unit)? = { null }

    /**
     * Before [next] is published: commits its `INTERMEDIATES` set when it is another than [published], or returns the
     * unpublication to run once [next] is visible when it serves none; carries a same-generation republication's
     * metadata to the held publication. A throw while preparing aborts the publish with nothing changed.
     */
    internal fun beforePublish(next: GenerationSnapshot): (() -> Unit)? {
        val served = next.datasets[Dataset.INTERMEDIATES]?.takeIf { it.generationId != null }
        val current = published
        if (current != null && served?.generationId == current.generationId) {
            current.latest = served
            return null
        }
        if (served == null) return if (current == null) null else ::unpublish
        commit(PreloadIndex.of(served))
        return null
    }

    /** [set] published and every index committed with it, under [lock]; a throw while preparing changes nothing. */
    private fun commit(set: PreloadIndex?) {
        synchronized(lock) {
            val apply = prepare(set)
            published = set
            apply?.invoke()
        }
    }

    /**
     * The set unpublished once the generation reference serves none. A throw here leaves every index holding the
     * previous set, which an evaluation then reports as held: the safe side of a removal.
     */
    @Suppress("TooGenericExceptionCaught") // The publish already landed; a failed removal is logged, never thrown.
    private fun unpublish() {
        try {
            commit(null)
        } catch (t: Throwable) {
            absorb(t)
            logger.safeLog(LogLevel.ERROR, "unpublishing the preload set threw; the indexes keep it (spec §7.4)", t)
        }
    }

    /** [indexed] holding [published]: itself when it does, else republished under a new id with its anchors as they are. */
    public fun holding(indexed: IndexedSnapshot): IndexedSnapshot = AnchorSnapshots.withPreload(indexed, published)
}

/**
 * The preload-set publication over this runtime's generation reference (spec §7.4 "The preload set"): it runs before
 * each publish of the reference, so every index holds a served generation's set before it is served. One per `Revokt`,
 * built by the binding once, before `start()`.
 */
@RevoktInternalApi
public fun CrliteRuntime.preloadPublication(): PreloadPublication {
    check(snapshot.beforePublish == null) { "one preload publication per runtime" }
    return PreloadPublication(logger).also { snapshot.beforePublish = it::beforePublish }
}
