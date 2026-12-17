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
internal class SnapshotRef(
    initial: GenerationSnapshot,
) {
    @Volatile
    var snapshot: GenerationSnapshot = initial
        private set

    /**
     * Runs on the publishing thread before each [publish] makes its snapshot visible: the preload publication (spec §7.4
     * "The preload set"), so every candidate index holds the set of an `INTERMEDIATES` generation before anything reads
     * that generation here. A throw aborts the publish, nothing made visible; what it returns runs once the snapshot is
     * visible (an unpublished set's indexes, after the generation reference stops serving it). Null: nothing runs.
     */
    @Volatile
    var beforePublish: ((GenerationSnapshot) -> (() -> Unit)?)? = null

    fun publish(next: GenerationSnapshot) {
        val after = beforePublish?.invoke(next)
        snapshot = next
        after?.invoke()
    }

    override fun toString(): String = "SnapshotRef($snapshot)"
}
