// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.preload.PreloadIndex
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.IndexedSnapshot

/**
 * Which preload set the candidate indexes hold (spec §7.4 "The preload set"): [published], the publication of the
 * `INTERMEDIATES` generation the generation reference serves. One per `Revokt`. `@RevoktInternalApi`: the binding's
 * plumbing.
 *
 * - **Prepare, then apply.** [beforePublish] makes each publish of the generation reference visible
 *   (`SnapshotRef.beforePublish`). When the set served changes, the binding's [prepare] first builds every index's
 *   replacement, staged, and returns the apply, which only assigns them; then, under [lock], the indexes, [published]
 *   last, and the snapshot change together, with no allocation once anything changed. A throw while preparing changes
 *   nothing and aborts the publish: an install fails before its pointer flip, a load or a reset serves what it served,
 *   every reader keeps the previous set, and a retry prepares again. The candidates were built at load (Load's step 4).
 * - **A new set** is applied to the indexes, then [published], then the generation is made visible: the state,
 *   readiness and a handshake that read the generation find every index holding its set, and an evaluation that read
 *   its index before reports the previous set it holds.
 * - **No set served** (a reset that left none): the generation reference stops serving the previous generation, then
 *   every index and [published] drop the set, all prepared before and applied under [lock], so a new index cannot
 *   take the retired set in between, and an evaluation that read its index before reports the set it holds.
 * - **The same generation again** (an `UNCHANGED` poll, a reload) changes no index: its metadata becomes the held
 *   publication's latest ([PreloadIndex.latest]).
 * - **An index built meanwhile** takes [holding] under [lock], so none is left holding a replaced set.
 */
@RevoktInternalApi
public class PreloadPublication internal constructor() {
    /** Guards [published] and every index's commit, so a commit and a new index never interleave. */
    public val lock: Any = Any()

    /** The published set, null when none; written under [lock] only, read by any thread. */
    @Volatile
    public var published: PreloadIndex? = null
        private set

    /**
     * Prepares every index's replacement holding the set given, staged, and returns the apply that assigns them,
     * allocating nothing; called under [lock]. Null: no index to republish (the binding off its loader: `close()`'s final
     * clear). The binding's, set before any publish.
     */
    @Volatile
    public var prepare: (PreloadIndex?) -> (() -> Unit)? = { null }

    /**
     * Makes [next] visible through [expose], changing the set every index holds with it when [next] serves another
     * `INTERMEDIATES` set than [published]; a same-generation republication's metadata becomes the held publication's.
     * A throw while preparing aborts the publish with nothing changed.
     */
    internal fun beforePublish(
        next: GenerationSnapshot,
        expose: () -> Unit,
    ) {
        val served = next.datasets[Dataset.INTERMEDIATES]?.takeIf { it.generationId != null }
        val current = published
        if (current != null && served?.generationId == current.generationId) {
            current.latest = served
            return expose()
        }
        if (served == null && current == null) return expose()
        val set = served?.let { PreloadIndex.of(it) }
        synchronized(lock) {
            val apply = prepare(set)
            if (set != null) {
                apply?.invoke()
                published = set
                expose()
            } else {
                expose()
                apply?.invoke()
                published = null
            }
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
    return PreloadPublication().also { snapshot.beforePublish = it::beforePublish }
}
