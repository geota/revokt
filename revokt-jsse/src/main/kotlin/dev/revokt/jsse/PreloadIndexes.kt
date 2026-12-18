// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.RevoktInternalApi
import dev.revokt.engine.preload.PreloadIndex
import dev.revokt.engine.runtime.PreloadPublication
import dev.revokt.engine.runtime.preloadPublication
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.IndexedSnapshot
import java.util.IdentityHashMap

/**
 * [owner]'s preload set and the candidate indexes that hold it (spec §7.4 "The preload set"): the [publication], which
 * changes the set every index holds as the generation reference changes the set it serves, every index's replacement
 * prepared here ([prepareAll]); and [start][Revokt.start]'s first snapshots, given the published set ([firstSnapshots]).
 * Every index built takes the set under the publication's lock.
 */
internal class PreloadIndexes(
    private val owner: Revokt,
) {
    val publication: PreloadPublication = owner.runtime.preloadPublication().also { it.prepare = ::prepareAll }

    /** A test seam: runs on [start][Revokt.start]'s thread just before [firstSnapshots] takes the lock; null outside tests. */
    @Volatile
    @get:JvmSynthetic
    @set:JvmSynthetic
    var beforeFirstSnapshots: (() -> Unit)? = null

    /**
     * [Revokt.start]'s first snapshots, under its lock, before the flip: [evaluatorIndex] for [Revokt.evaluator] and each
     * of [snapshots] for its trust manager, each holding the published set, under the publication's lock, since the
     * start task may already have published one; the default delegate's shares the evaluator's.
     */
    fun firstSnapshots(
        evaluatorIndex: IndexedSnapshot?,
        snapshots: Map<RevoktTrustManager, IndexedSnapshot>,
    ) {
        beforeFirstSnapshots?.invoke()
        synchronized(publication.lock) {
            owner.indexed = evaluatorIndex?.let(publication::holding)
            for ((manager, snapshot) in snapshots) {
                manager.anchors = if (snapshot === evaluatorIndex) owner.indexed else publication.holding(snapshot)
            }
        }
    }

    /**
     * The preload set's republication (spec §7.4 "The preload set"), prepared under the publication's lock: every live
     * trust manager's index and [Revokt.evaluator]'s that does not hold [set] (null: none) gets its replacement, under a
     * new `AnchorSnapshot.id`, its anchors as they are, staged; the returned apply only assigns them, allocating nothing,
     * one reference each, so a handshake reads the old index or the new one and a throw while preparing leaves every index
     * as it was. An index two of them share (the default delegate's and the evaluator's) is replaced once and stays
     * shared. The trust managers
     * are read from the registry's published list, without the factory lock; one not registered yet takes the set under
     * the same lock ([TrustManagerFactory.trustManagerLocked]), as [Revokt.start] does for the instances it gives their
     * first snapshot. Off the loader (`close()`'s final clear, once the loader has stopped and nothing reads) there is
     * nothing to republish: null.
     */
    fun prepareAll(set: PreloadIndex?): (() -> Unit)? {
        if (!owner.onLoader()) return null
        val replaced = IdentityHashMap<IndexedSnapshot, IndexedSnapshot>()
        val next = { current: IndexedSnapshot ->
            replaced.getOrPut(current) { AnchorSnapshots.withPreload(current, set) }
        }
        val live = owner.registry.livePublished()
        // Staged now, so the apply only assigns: an indexed loop over arrays, with no iterator or box to allocate.
        val managers = arrayOfNulls<RevoktTrustManager>(live.size)
        val anchors = arrayOfNulls<IndexedSnapshot>(live.size)
        var count = 0
        for (tm in live) {
            val current = tm.anchors ?: continue
            managers[count] = tm
            anchors[count] = next(current)
            count++
        }
        val evaluator = owner.indexed?.let(next)
        val staged = count
        return {
            for (i in 0 until staged) checkNotNull(managers[i]).anchors = anchors[i]
            if (evaluator != null) owner.indexed = evaluator
        }
    }
}
