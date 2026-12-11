// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.preload

import dev.revokt.RevoktInternalApi
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.walker.PreloadCandidates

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

    /** The `INTERMEDIATES` generation the set is, `"<ts>"`: `AnchorSnapshot.preloadGenerationId`. */
    public val generationId: String get() = set.generationId

    override fun toString(): String = "PreloadIndex($set)"

    internal companion object {
        /** The index of [generation]'s preload set, its certificates parsed under [canonicaliser]. */
        fun of(
            generation: DatasetGeneration,
            canonicaliser: (ByteArray) -> String?,
        ): PreloadIndex {
            val set = requireNotNull(generation.preload) { "an INTERMEDIATES generation without its preload set" }
            return PreloadIndex(generation, set, PreloadCandidates(set.certificates, canonicaliser))
        }
    }
}
