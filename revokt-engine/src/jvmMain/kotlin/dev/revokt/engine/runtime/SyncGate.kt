// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.LogLevel
import dev.revokt.RevoktLogger
import dev.revokt.engine.crlset.CrlSetSync
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.DatasetSync
import dev.revokt.engine.update.DueGate
import dev.revokt.engine.update.RemoteSettingsSync
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog
import kotlin.random.Random

/**
 * The due-time gate of spec §5.1 for one [CrliteRuntime]: the store-step condition ([servedNoLive], and each of the
 * source's [others]' own, or the seed re-check's `ONECRL` part's) and the stored successes, read from every synced
 * dataset's `updater.json` (`s` the earliest), over [DueGate]; the jitter of a skip from [random], the schedule's
 * source. The runtime adds the unresolved store read, which leaves every trigger due before this is asked.
 */
internal class SyncGate(
    private val store: StoreLayout?,
    private val random: Random,
    private val logger: RevoktLogger,
    updater: RemoteSettingsSync?,
    /** The CRLSet source (crlset.md, B168): its success and store step join the others'. */
    private val crlSet: CrlSetSync?,
    /** The seed's `ONECRL` part, which joins them while the seed re-check syncs it ([OneCrlSeedStep.gated]). */
    private val oneCrlSeed: OneCrlSeedStep,
) {
    /** The source's other datasets (§7.1 "Datasets in one sync"): their successes and store steps join CRLite's. */
    private val others: List<DatasetSync> = updater?.otherSyncs.orEmpty()

    /**
     * Whether the start task's store step (or a re-read of it) served no `live` generation: it fell to `previous`, the
     * seed or nothing, or `start()` installed the seed itself. Every trigger is due while it is set, so the sync that
     * heals the store is never held off; the first sync after it that writes `datasetLastSuccessAtMillis` clears it
     * ([noteSuccess]).
     */
    @Volatile
    var servedNoLive: Boolean = true

    /**
     * Null when a trigger at [nowMillis] is due, else when the schedule syncs next, `s + POLL_INTERVAL` plus the jitter
     * ([DueGate]). Due while [servedNoLive], when no dataset is stored here, and when `datasetLastSuccessAtMillis`
     * (§6.5) is absent, unreadable (a malformed value or `updater.json`, or a read that throws, which is logged and
     * counts nothing: the sync that follows reads the file again), after [nowMillis], or before
     * `seedInstalledAtMillis`: a seed installed since the last success waits for a sync attempt to open its §8 `STALE`
     * gate, which a skip would hold shut until the next interval. When the gate would skip, [holds]
     * decides, and only a skip that holds draws the jitter. Read before the backoff check, writes nothing, and applies
     * to the seed re-check as to a fetching sync. A fatal error propagates.
     */
    @Suppress("ReturnCount") // One return per condition that leaves the trigger due.
    fun skipUntilMillis(
        nowMillis: Long,
        holds: () -> Boolean,
    ): Long? {
        if (servedNoLive || others.any { it.servedNoLive || it.unresolved }) return null
        if (crlSetHeld() || oneCrlSeed.held) return null
        val records = updaters(nowMillis).map { (root, updater) -> read(root, updater) ?: return null }
        if (records.isEmpty()) return null
        // s: the earliest success of the datasets synced (§5.1); a seed installed since any of them keeps it due.
        val s = DueGate.earliest(records.map { it.datasetLastSuccessAtMillis })
        val seedInstalled = records.mapNotNull { it.seedInstalledAtMillis }.maxOrNull()
        if (s == null || (seedInstalled != null && seedInstalled > s)) return null
        if (!DueGate.skips(s, nowMillis) || !holds()) return null
        return DueGate.nextAtMillis(checkNotNull(s), random)
    }

    /** Whether the CRLSet source's store step served no `live` generation or stays unresolved: every trigger is due. */
    private fun crlSetHeld(): Boolean = crlSet != null && (crlSet.servedNoLive || crlSet.unresolved)

    /**
     * Every synced dataset's `updater.json` read, by its key prefix: CRLite's, the source's others' or the re-checked
     * `ONECRL` part's, the CRLSet's.
     */
    private fun updaters(nowMillis: Long): List<Pair<String, () -> StoreRead<UpdaterRead>>> =
        (listOfNotNull(store, oneCrlSeed.gated?.store) + others.map { it.store })
            .map { l -> l.root to { l.updater(nowMillis) } } +
            listOfNotNull(crlSet?.store?.let { c -> c.root to { c.updater(nowMillis) } })

    /** [root]'s `updater.json`, or null when it is absent, malformed or its read throws (logged): the trigger is due. */
    @Suppress("TooGenericExceptionCaught") // A read that throws leaves the trigger due.
    private fun read(
        root: String,
        updater: () -> StoreRead<UpdaterRead>,
    ): UpdaterRecord? =
        try {
            (updater() as? StoreRead.Found)?.value?.record
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t)) throw t
            logger.safeLog(LogLevel.WARN, "$root: reading updater.json for the due-time gate threw", t)
            null
        }

    /**
     * Clears [servedNoLive] once a sync has written `datasetLastSuccessAtMillis` at [nowMillis]: [written] is the
     * `updater.json` the sync wrote, a fetching sync's or the seed re-check's (null: none).
     */
    fun noteSuccess(
        nowMillis: Long,
        written: UpdaterRecord?,
    ) {
        if (written?.datasetLastSuccessAtMillis == nowMillis) servedNoLive = false
    }
}
