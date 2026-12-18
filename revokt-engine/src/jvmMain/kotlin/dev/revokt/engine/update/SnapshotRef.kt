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
     * Makes each [publish]'s snapshot visible in its stead, on the publishing thread: the preload publication (spec §7.4
     * "The preload set"), which prepares every candidate index before anything changes, then makes the snapshot visible
     * (the function it is given) together with the indexes, so a served `INTERMEDIATES` generation and the set every
     * index holds change as one. A throw before it calls that function aborts the publish, nothing made visible. Null:
     * the snapshot is made visible at once.
     */
    @Volatile
    var beforePublish: ((GenerationSnapshot, () -> Unit) -> Unit)? = null

    /**
     * While set, what every [publish] applies to its snapshot first: a seed's staged `ONECRL` part riding on `CRLITE`'s
     * publish, so an activation and both datasets go out at once (onecrl.md §2).
     */
    var carry: ((GenerationSnapshot) -> GenerationSnapshot)? = null

    /** Publishes [next]; `resetState()`'s private reference also swaps it into the published one at activation. */
    open fun publish(next: GenerationSnapshot) {
        val visible = carry?.invoke(next) ?: next
        val hook = beforePublish
        if (hook == null) snapshot = visible else hook(visible) { snapshot = visible }
    }

    override fun toString(): String = "SnapshotRef($snapshot)"
}
