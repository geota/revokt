// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.preload.PreloadIndex
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.absorb
import dev.revokt.safeLog

/**
 * Which preload set the candidate indexes hold (spec §7.4 "The preload set"): [published], the set of the
 * `INTERMEDIATES` generation the generation reference serves, its certificates parsed once under [canonicaliser]. One
 * per `Revokt`. `@RevoktInternalApi`: the binding's plumbing.
 *
 * - **One view.** [beforePublish] runs before each generation snapshot is published (`SnapshotRef.beforePublish`), on the
 *   publishing thread: when the snapshot serves another set than [published], the new set is published and every index
 *   republished with it ([republish], the binding's), under [lock], before the generation becomes visible. So the state,
 *   readiness and a handshake that reads the new generation find every index holding its set; an index read before
 *   that holds the previous set, which is what its evaluation reports.
 * - **Republication** ([holding]): an index not holding [published] is republished with it under a new
 *   `AnchorSnapshot.id`, its anchors as they are ([AnchorSnapshots.withPreload]); `getAcceptedIssuers()` is not called.
 *   An index built meanwhile is given the set under [lock] too, so none is left holding a replaced set.
 * - **The same generation again** (an `UNCHANGED` poll, a reload) republishes nothing: its latest metadata is carried to
 *   the held set ([PreloadIndex.latest]), so an evaluation holding it never ages it from an older poll.
 * - **No generation served** (a reset that left none) unpublishes the set: every index then holds none, as the
 *   generation reference serves none.
 * - **Fail closed.** A set whose index fails to build leaves [published] in place, logged at `WARN` once per
 *   generation; a generation whose set failed to build at load was never published (§7.4 "The generation").
 */
@RevoktInternalApi
public class PreloadPublication internal constructor(
    private val canonicaliser: (ByteArray) -> String?,
    private val logger: RevoktLogger,
) {
    /** Guards [published] and every index's republication, so a republication and a new index never interleave. */
    public val lock: Any = Any()

    /** The published set, null when none; written under [lock] by [beforePublish] only, read by any thread. */
    @Volatile
    public var published: PreloadIndex? = null
        private set

    /** Republishes every index with the set given, called under [lock]; the binding's, set before any publish. */
    @Volatile
    public var republish: (PreloadIndex?) -> Unit = {}

    /** The generation whose index last failed to build, so it is not built again on every publish. */
    private var failed: String? = null

    /**
     * Before [next] is published: publishes its `INTERMEDIATES` set when it is another than [published] and republishes
     * every index with it, carries a same-generation republication's metadata to the held set, or unpublishes the set
     * when [next] serves none. True when [published] changed. Serialised by the generation reference's writers.
     */
    internal fun beforePublish(next: GenerationSnapshot): Boolean {
        val served = next.datasets[Dataset.INTERMEDIATES]?.takeIf { it.generationId != null }
        val current = published
        if (current != null && served?.generationId == current.generationId) {
            current.latest = served
            return false
        }
        if (served == null && current == null) return false
        if (served != null && served.generationId == failed) return false
        val built = served?.let { build(it, current) ?: return false }
        failed = null
        synchronized(lock) {
            published = built
            republish(built)
        }
        return true
    }

    @Suppress("TooGenericExceptionCaught") // §7.4: a set that fails to build leaves the published one in place.
    private fun build(
        served: DatasetGeneration,
        current: PreloadIndex?,
    ): PreloadIndex? =
        try {
            PreloadIndex.of(served, canonicaliser)
        } catch (t: Throwable) {
            absorb(t)
            failed = served.generationId
            logger.safeLog(
                LogLevel.WARN,
                "the preload set of intermediates generation ${served.generationId} did not build; the published set " +
                    "(${current?.generationId}) is kept (intermediates.md \"The preload set\")",
                t,
            )
            null
        }

    /** [indexed] holding [published]: itself when it does, else republished under a new id with its anchors as they are. */
    public fun holding(indexed: IndexedSnapshot): IndexedSnapshot = AnchorSnapshots.withPreload(indexed, published)
}
