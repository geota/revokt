// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.engine.generation.GenerationSnapshot
import kotlin.concurrent.Volatile

/**
 * The one `@Volatile` reference a handshake reads the published [GenerationSnapshot] through (spec §3 "Purity gate").
 * Its only writers are the loader dispatcher and, in the sole-seed synchronous path of §4 S, the `start()` caller
 * before any loader task exists; [publish] is serialised by them, never called from a handshake.
 */
internal open class SnapshotRef(
    initial: GenerationSnapshot,
) {
    @Volatile
    var snapshot: GenerationSnapshot = initial
        private set

    /**
     * While set, what every [publish] applies to its snapshot first: a seed's staged `ONECRL` part riding on `CRLITE`'s
     * publish, so an activation and both datasets go out at once (onecrl.md §2).
     */
    var carry: ((GenerationSnapshot) -> GenerationSnapshot)? = null

    /** Publishes [next]; `resetState()`'s private reference also swaps it into the published one at activation. */
    open fun publish(next: GenerationSnapshot) {
        snapshot = carry?.invoke(next) ?: next
    }

    override fun toString(): String = "SnapshotRef($snapshot)"
}
