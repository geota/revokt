// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.PreparedGeneration
import dev.revokt.RevoktInternalApi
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
     * publish, so both datasets go out at once (onecrl.md §2). It only builds the snapshot: whether it went out is read
     * off the reference afterwards, since the publish can still fail.
     */
    var carry: ((GenerationSnapshot) -> GenerationSnapshot)? = null

    /**
     * Whether the reference handshakes read holds [prepared], by identity: from then on a reader may query it, so the
     * loader no longer closes it, even when the publish that exposed it threw afterwards ([beforePublish] runs on both
     * sides of the write). `resetStoredData()`'s private reference answers for the published one.
     */
    @OptIn(RevoktInternalApi::class)
    open fun exposes(prepared: PreparedGeneration): Boolean = snapshot.crlite?.prepared === prepared

    /** Publishes [next]; `resetStoredData()`'s private reference swaps a new `CRLITE` generation into the published one. */
    open fun publish(next: GenerationSnapshot) {
        val visible = carry?.invoke(next) ?: next
        val hook = beforePublish
        if (hook == null) snapshot = visible else hook(visible) { snapshot = visible }
    }

    override fun toString(): String = "SnapshotRef($snapshot)"
}
