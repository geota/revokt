// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.preload

import dev.revokt.RevoktInternalApi
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.walker.PreloadCandidates
import kotlin.concurrent.Volatile

/**
 * One published preload set as the candidate indexes hold it (spec §7.4 "The preload set"): the `INTERMEDIATES`
 * [generation] it was published with, its [set] (the preload keys), and the [candidates] built from it once, which every
 * trust manager's index and the evaluator's share. Immutable. `@RevoktInternalApi`: the JVM binding passes it from the
 * publication to the anchor snapshot builds.
 */
@RevoktInternalApi
public class PreloadIndex internal constructor(
    internal val generation: DatasetGeneration,
    internal val set: PreloadSet,
    internal val candidates: PreloadCandidates,
) {
    init {
        require(generation.generationId == set.generationId) { "the preload set is another generation's" }
    }

    /**
     * This publication's latest metadata (spec §7.4 "Freshness"): [generation] at first, then each republication of the
     * same generation while this set stays published, an `UNCHANGED` poll's included, which restarts its age without
     * republishing any index. What an evaluation holding this set reads as `Verdict.dataStates[INTERMEDIATES]`, whatever
     * is served by then: never an older poll's, nor a later publication's of the same `<ts>` (a reinstall after a reset).
     */
    @Volatile
    internal var latest: DatasetGeneration = generation

    /** The `INTERMEDIATES` generation the set is, `"<ts>"`: `AnchorSnapshot.preloadGenerationId`. */
    public val generationId: String get() = set.generationId

    override fun toString(): String = "PreloadIndex($set)"

    internal companion object {
        /** The publication of [generation]'s preload set, with the candidates its load built; parses nothing. */
        fun of(generation: DatasetGeneration): PreloadIndex {
            val set = requireNotNull(generation.preload) { "an INTERMEDIATES generation without its preload set" }
            return PreloadIndex(generation, set, set.candidates)
        }
    }
}
