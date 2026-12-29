// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.AnchorSnapshot
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.preload.PreloadIndex

/**
 * An anchor snapshot and the [CandidateIndex] built from it, published as one reference (spec §5.1 decision step 1),
 * so the one read per evaluation never pairs an index with another snapshot's id. `@RevoktInternalApi` so that the
 * JVM binding can hold the one its anchor snapshot build returns (spec §3.1 item 4); the index stays internal.
 *
 * [preload] (M2, spec §7.4 "The preload set") is the preload set the index holds, null when it holds none: its
 * candidates are the index's preload, its generation is the snapshot's `preloadGenerationId`, and decision step 8 splits
 * `NOT_ENROLLED` by its keys, so one read of this reference gives the evaluation one set.
 *
 * [origins] are the roots the platform ships (spec §4.1 "Where a root comes from"): read by the build where a policy has a
 * condition or a source provides `CT_LOGS`, else when something first asks.
 */
@RevoktInternalApi
public class IndexedSnapshot internal constructor(
    public val snapshot: AnchorSnapshot,
    internal val index: CandidateIndex,
    internal val preload: PreloadIndex? = null,
    internal val shipped: Lazy<AnchorOrigins> = lazyOf(AnchorOrigins.NONE),
) {
    internal val origins: AnchorOrigins get() = shipped.value

    /** Whether [other] says the same about which roots the platform ships, or neither has been asked. */
    public fun sameOrigins(other: IndexedSnapshot): Boolean =
        (!shipped.isInitialized() && !other.shipped.isInitialized()) || origins.sameAs(other.origins)

    init {
        require(snapshot.preloadGenerationId == preload?.generationId) { "the snapshot names another preload set" }
        require(index.preloadPart === preload?.candidates) { "the index holds another preload set" }
    }
}
