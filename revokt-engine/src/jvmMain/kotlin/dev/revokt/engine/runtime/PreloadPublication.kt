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
 * Which preload set the candidate indexes hold (spec §7.4 "The preload set"): [published], the set of the `INTERMEDIATES`
 * generation the generation reference ([generation]) last served when [refresh] ran, its certificates parsed once under
 * [canonicaliser]. One per `Revokt`; the JVM binding runs [refresh] and every republication on its loader, one at a time,
 * after each loader step that may have published a generation, and passes [published] to every anchor snapshot it
 * builds. `@RevoktInternalApi`: the binding's plumbing.
 *
 * - **Republication** ([republish]): an index not holding [published] is republished with it under a new
 *   `AnchorSnapshot.id`, its anchors as they are ([AnchorSnapshots.withPreload]); `getAcceptedIssuers()` is not called.
 * - **Fail closed.** A set whose index fails to build leaves [published] in place, logged at `WARN` once per generation;
 *   a generation whose set failed to build at load was never published (§7.4 "The generation"), so it never reaches
 *   here.
 * - **Only an install or a load publishes.** A served entry with no generation (none installed yet, or a reset that
 *   left none until its first sync) leaves [published] in place: a reset leaves the anchor snapshots untouched (§4
 *   `resetState`), and the set stays Mozilla's signed one.
 */
@RevoktInternalApi
public class PreloadPublication internal constructor(
    private val generation: () -> GenerationSnapshot,
    private val canonicaliser: (ByteArray) -> String?,
    private val logger: RevoktLogger,
) {
    /** The published set, null when none; written by [refresh] only, read by any thread. */
    @Volatile
    public var published: PreloadIndex? = null
        private set

    /** The generation whose index last failed to build, so it is not built again on every step. Loader only. */
    private var failed: String? = null

    /**
     * Reads the served `INTERMEDIATES` generation and publishes its set when it is another generation's than
     * [published]'s; true when [published] changed. On the loader only.
     */
    public fun refresh(): Boolean {
        val served = generation().datasets[Dataset.INTERMEDIATES]?.takeIf { it.generationId != null } ?: return false
        val current = published
        if (served.generationId == current?.generationId || served.generationId == failed) return false
        @Suppress("TooGenericExceptionCaught") // §7.4: a set that fails to build leaves the published one in place.
        val built =
            try {
                PreloadIndex.of(served, canonicaliser)
            } catch (t: Throwable) {
                absorb(t)
                failed = served.generationId
                logger.safeLog(
                    LogLevel.WARN,
                    "the preload set of intermediates generation ${served.generationId} did not build; the published " +
                        "set (${current?.generationId}) is kept (intermediates.md \"The preload set\")",
                    t,
                )
                return false
            }
        failed = null
        published = built
        return true
    }

    /** [indexed] holding [published]: itself when it does, else republished under a new id with its anchors as they are. */
    public fun republish(indexed: IndexedSnapshot): IndexedSnapshot = AnchorSnapshots.withPreload(indexed, published)

    /** Whether [indexed] holds [published]. */
    public fun holdsPublished(indexed: IndexedSnapshot?): Boolean = indexed == null || indexed.preload === published
}
