// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.LogLevel
import dev.revokt.RevoktLogger
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.DueGate
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog
import kotlin.random.Random

/**
 * The due-time gate of spec §5.1 for one [CrliteRuntime]: the store-step condition ([servedNoLive]) and the stored
 * success, read from [store]'s `updater.json`, over [DueGate]; the jitter of a skip from [random], the schedule's
 * source. The runtime adds the unresolved store read, which leaves every trigger due before this is asked.
 */
internal class SyncGate(
    private val store: StoreLayout?,
    private val random: Random,
    private val logger: RevoktLogger,
) {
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
     * (§6.5) is absent, unreadable (a malformed `updater.json`, or a read that throws, which is logged and counts
     * nothing: the sync that follows reads the file again) or after [nowMillis]. When the gate would skip, [holds]
     * decides, and only a skip that holds draws the jitter. Read before the backoff check, writes nothing, and applies
     * to the seed re-check as to a fetching sync. A fatal error propagates.
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // A read that throws leaves the trigger due.
    fun skipUntilMillis(
        nowMillis: Long,
        holds: () -> Boolean,
    ): Long? {
        if (servedNoLive) return null
        val store = store ?: return null
        val record =
            try {
                (store.updater(nowMillis) as? StoreRead.Found)?.value?.record
            } catch (t: Throwable) {
                restoreInterrupt(t)
                if (isFatal(t)) throw t
                logger.safeLog(LogLevel.WARN, "${store.root}: reading updater.json for the due-time gate threw", t)
                null
            } ?: return null
        // One dataset is synced here; with more, each one's success joins this list.
        val s = DueGate.earliest(listOf(record.datasetLastSuccessAtMillis))
        if (!DueGate.skips(s, nowMillis) || !holds()) return null
        return DueGate.nextAtMillis(checkNotNull(s), random)
    }

    /**
     * Clears [servedNoLive] once a sync has written `datasetLastSuccessAtMillis` at [nowMillis]: [written] is the
     * `updater.json` a fetching sync wrote (null: none), [result] the seed re-check's, which writes it on `INSTALLED`
     * and `UNCHANGED`.
     */
    fun noteSuccess(
        nowMillis: Long,
        written: UpdaterRecord?,
        result: SyncResult? = null,
    ) {
        val wrote =
            if (result == null) {
                written?.datasetLastSuccessAtMillis == nowMillis
            } else {
                result.outcome == SyncOutcome.INSTALLED || result.outcome == SyncOutcome.UNCHANGED
            }
        if (wrote) servedNoLive = false
    }
}
