// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.RevoktLimits
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.engine.store.SourceRecord
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRead
import dev.revokt.engine.store.UpdaterRecord

/**
 * An `updater.json` as the loader reads it: its [record], and the store failures reading it cost (spec §6.5,
 * `storeFailures`, #178): a malformed file is one and reads as an empty record; each dropped source entry and a
 * `sources` member that is not an object are one each. The watermark an empty record loses is floored at the live
 * generation's timestamp by [SyncRules].
 */
internal class LoadedUpdater(
    val record: UpdaterRecord,
    val storeFailures: Int,
) {
    override fun toString(): String = "LoadedUpdater($record, storeFailures=$storeFailures)"

    companion object {
        fun of(read: StoreRead<UpdaterRead>): LoadedUpdater =
            when (read) {
                StoreRead.Absent -> LoadedUpdater(UpdaterRecord(), 0)
                StoreRead.Malformed -> LoadedUpdater(UpdaterRecord(), 1)
                is StoreRead.Found -> LoadedUpdater(read.value.record, read.value.storeFailures)
            }
    }
}

/**
 * The `updater.json` transition at the end of one sync of one source (spec §6.5, §7.1), over [UpdaterRecord]:
 * - every outcome sets `datasetLastAttemptAtMillis` and the source's `lastAttemptAtMillis` to now ("written at the end
 *   of every sync whatever its outcome");
 * - `INSTALLED`, `UNCHANGED` and `SKIPPED` with `ROLLBACK_REFUSED`, the syncs that did not fail, also set
 *   `datasetLastSuccessAtMillis` to now, in that same write (§5.1's due-time gate); `BACKOFF` and `FAILED` leave it;
 * - `INSTALLED` advances the cursor (`lastVerifiedLastModified`) to `<ts>` and `lastVerifiedAtMillis`, after the
 *   pointer flip, in the same write as the install. The watermark is raised to the higher of it and `<ts>`, except
 *   for an install made with no generation loaded (§7.1), which sets it to `<ts>`: an older changeset installed then
 *   moves the watermark and the cursor back with the generation, as Firefox's local timestamp becomes the imported
 *   data's;
 * - `UNCHANGED` and `INSTALLED` end a run of failures (`consecutiveFailures = 0`);
 * - `FAILED`, whatever its [SyncStopReason], is a feed failure: `consecutiveFailures + 1`, leaving the cursor,
 *   `lastVerified*` and the watermark untouched;
 * - `SKIPPED` is not: `ROLLBACK_REFUSED` (§7.1) keeps `consecutiveFailures` and `lastVerified*`, and `BACKOFF`
 *   fetched nothing: the attempt fields only.
 *
 * The backoff (§7.1 "honour `Backoff` and `Retry-After` up to `MAX_BACKOFF`"): every outcome that polled sets
 * `backoffUntilMillis` to now + the server's wait when the response carried one; otherwise a failure waits the computed
 * [failureBackoffMillis] and any other outcome clears it. Every wait is clamped to `MAX_BACKOFF` and the sum
 * saturates; `UpdaterJson` clamps it again on write and on read.
 */
internal object UpdaterTransitions {
    /** §7.1 "poll at most every 6 h": the cap of the computed failure backoff (§5.1 limits, `MAX_BACKOFF`). */
    val POLL_INTERVAL_MILLIS: Long = RevoktLimits.POLL_INTERVAL

    /** The first failure's wait; each further consecutive failure doubles it, up to [POLL_INTERVAL_MILLIS]. */
    const val FIRST_FAILURE_BACKOFF_MILLIS: Long = 15L * 60 * 1_000

    /** §7.2 `signedSourceFailing`: this many consecutive failures or more. */
    const val SIGNED_SOURCE_FAILURES: Int = 3

    /**
     * [record] after a sync of [sourceId] that ended at [nowMillis] with [stopReason] (`SKIPPED` or `FAILED`), or, when
     * [stopReason] is null, `INSTALLED` when [signedTimestampMillis] is given and `UNCHANGED` otherwise. For `INSTALLED`,
     * [signedTimestampMillis] is the installed changeset's `<ts>`, and [noneLoaded] whether it installed with no
     * generation loaded (§7.1): the watermark is then set to `<ts>`, lowered if it was higher, as Firefox's local
     * timestamp becomes the imported data's; otherwise it is raised to the higher of the two. [serverBackoffMillis] is
     * the longest `Backoff` or `Retry-After` of the sync's responses (`ClientResult.backoffMillis`), null when none.
     * [verifiedPoll] when the sync, `INSTALLED` or `UNCHANGED`, verified a `LAST_VERIFIED_POLL` dataset's changeset: it
     * then sets `datasetVerifiedPollAtMillis` and the source's `lastVerifiedAtMillis` to now in the same write, so a load
     * can tell the poll is that source's (store.md, intermediates.md "Freshness", B169).
     */
    @Suppress("LongParameterList") // One per input of the transition; the last two are a dataset's or an install's.
    fun after(
        record: UpdaterRecord,
        sourceId: String,
        stopReason: SyncStopReason?,
        nowMillis: Long,
        signedTimestampMillis: Long? = null,
        serverBackoffMillis: Long? = null,
        noneLoaded: Boolean = false,
        verifiedPoll: Boolean = false,
    ): UpdaterRecord {
        requireTransition(stopReason, signedTimestampMillis, serverBackoffMillis, noneLoaded, verifiedPoll)
        val outcome =
            when {
                stopReason != null -> stopReason.outcome
                signedTimestampMillis != null -> SyncOutcome.INSTALLED
                else -> SyncOutcome.UNCHANGED
            }
        val attempted = (record.sources[sourceId] ?: SourceRecord()).copy(lastAttemptAtMillis = nowMillis)
        val source = source(attempted, outcome, stopReason, nowMillis, serverBackoffMillis)
        val success = if (succeeded(stopReason)) nowMillis else record.datasetLastSuccessAtMillis
        val poll = if (verifiedPoll) nowMillis else record.datasetVerifiedPollAtMillis
        if (signedTimestampMillis == null) {
            // A verified poll stamps its source's lastVerifiedAtMillis with the poll time, as an install does (B169).
            val stamped = if (verifiedPoll) source.copy(lastVerifiedAtMillis = nowMillis) else source
            return record.copy(
                datasetLastAttemptAtMillis = nowMillis,
                datasetLastSuccessAtMillis = success,
                datasetVerifiedPollAtMillis = poll,
                sources = record.sources + (sourceId to stamped),
            )
        }
        val verified = source.copy(lastVerifiedAtMillis = nowMillis)
        val raised = maxOf(record.watermarkMillis ?: Long.MIN_VALUE, signedTimestampMillis)
        val watermark = if (noneLoaded) signedTimestampMillis else raised
        return record.copy(
            watermarkMillis = watermark,
            datasetLastAttemptAtMillis = nowMillis,
            datasetLastSuccessAtMillis = success,
            datasetVerifiedPollAtMillis = poll,
            sources = record.sources + (sourceId to verified.copy(lastVerifiedLastModified = signedTimestampMillis)),
        )
    }

    /** Whether a sync that ended with [stopReason] did not fail, so it writes `datasetLastSuccessAtMillis` (§5.1). */
    fun succeeded(stopReason: SyncStopReason?): Boolean =
        stopReason == null || stopReason == SyncStopReason.ROLLBACK_REFUSED

    /** [after]'s preconditions: a stopped sync installs and verifies nothing, and a server wait is never negative. */
    private fun requireTransition(
        stopReason: SyncStopReason?,
        signedTimestampMillis: Long?,
        serverBackoffMillis: Long?,
        noneLoaded: Boolean,
        verifiedPoll: Boolean,
    ) {
        require(stopReason == null || signedTimestampMillis == null) { "a stopped sync ($stopReason) installs nothing" }
        require(!noneLoaded || signedTimestampMillis != null) { "noneLoaded is an install's" }
        require(!verifiedPoll || stopReason == null) { "only an INSTALLED or UNCHANGED sync verified the poll" }
        require(serverBackoffMillis == null || serverBackoffMillis >= 0) { "a server backoff is negative" }
    }

    /**
     * The source's one failure count and backoff after a whole sync of its datasets (spec §7.1 "Datasets in one sync":
     * one backoff and one `consecutiveFailures` for the source, as Firefox has one poll and one server backoff), from the
     * highest count and the latest backoff any of [records] holds for [sourceId] (fail closed: a file a crash left behind
     * never shortens a backoff or forgives a failure), after [stopReason], the sync's (null: `INSTALLED` or `UNCHANGED`).
     * Only `consecutiveFailures` and `backoffUntilMillis` of the result are meant; the loop writes them into every
     * dataset's entry.
     */
    fun sourceAfter(
        records: Collection<UpdaterRecord>,
        sourceId: String,
        stopReason: SyncStopReason?,
        nowMillis: Long,
        serverBackoffMillis: Long?,
    ): SourceRecord {
        val entries = records.mapNotNull { it.sources[sourceId] }
        val prior =
            SourceRecord(
                backoffUntilMillis = entries.mapNotNull { it.backoffUntilMillis }.maxOrNull(),
                consecutiveFailures = entries.maxOfOrNull { it.consecutiveFailures } ?: 0,
            )
        val outcome = stopReason?.outcome ?: SyncOutcome.UNCHANGED
        return source(prior, outcome, stopReason, nowMillis, serverBackoffMillis)
    }

    /**
     * [attempted] after [outcome] and [stopReason]: its failure count and backoff; an install's `lastVerified*` are
     * [after]'s.
     */
    private fun source(
        attempted: SourceRecord,
        outcome: SyncOutcome,
        stopReason: SyncStopReason?,
        nowMillis: Long,
        serverBackoffMillis: Long?,
    ): SourceRecord =
        when (outcome) {
            SyncOutcome.INSTALLED, SyncOutcome.UNCHANGED -> {
                attempted.copy(
                    consecutiveFailures = 0,
                    backoffUntilMillis = backoffUntil(nowMillis, serverBackoffMillis, null),
                )
            }

            SyncOutcome.FAILED -> {
                val failures = attempted.consecutiveFailures.let { if (it == Int.MAX_VALUE) it else it + 1 }
                val computed = failureBackoffMillis(failures)
                attempted.copy(
                    consecutiveFailures = failures,
                    backoffUntilMillis = backoffUntil(nowMillis, serverBackoffMillis, computed),
                )
            }

            // BACKOFF fetched nothing; ROLLBACK_REFUSED polled, so a server wait applies, and is not a failure (§7.1).
            SyncOutcome.SKIPPED -> {
                if (stopReason == SyncStopReason.BACKOFF) {
                    attempted
                } else {
                    attempted.copy(backoffUntilMillis = backoffUntil(nowMillis, serverBackoffMillis, null))
                }
            }
        }

    /**
     * The computed failure backoff after [consecutiveFailures] (at least 1) consecutive failures: 15 minutes, doubled
     * per further failure, capped at the 6 h poll interval (§5.1 limits: "computed failure backoff ≤ the 6 h poll
     * interval"; the spec leaves the curve open).
     */
    fun failureBackoffMillis(consecutiveFailures: Int): Long {
        require(consecutiveFailures >= 1) { "no failure to back off from" }
        var wait = FIRST_FAILURE_BACKOFF_MILLIS
        repeat(consecutiveFailures - 1) {
            wait *= 2
            if (wait >= POLL_INTERVAL_MILLIS) return POLL_INTERVAL_MILLIS
        }
        return wait
    }

    /**
     * When [sourceId] may next be polled: its `backoffUntilMillis`, at most [nowMillis] + `MAX_BACKOFF` (§6.5, clamped
     * again on read), or null when it has none and the poll interval alone decides.
     */
    fun nextAttemptAtMillis(
        record: UpdaterRecord,
        sourceId: String,
        nowMillis: Long,
    ): Long? {
        val until = record.sources[sourceId]?.backoffUntilMillis ?: return null
        return minOf(until, saturatingAdd(nowMillis, RevoktLimits.MAX_BACKOFF))
    }

    /**
     * §7.2's `signedSourceFailing` for [sourceId] at [nowMillis]: [SIGNED_SOURCE_FAILURES] consecutive failures or
     * more, or more than [signedSourceFailingAfterMillis] since the last verified changeset (`lastVerifiedAtMillis`,
     * else the seed's install, `seedInstalledAtMillis`, the dataset's last verified data). `ROLLBACK_REFUSED` advances
     * neither, so a source refused on every poll for longer than `signedSourceFailingAfter` is failing (§7.1). Internal
     * in 0.2; `RevoktState` is 0.3.
     */
    fun signedSourceFailing(
        record: UpdaterRecord,
        sourceId: String,
        nowMillis: Long,
        signedSourceFailingAfterMillis: Long,
    ): Boolean {
        require(signedSourceFailingAfterMillis >= 0) { "signedSourceFailingAfter is negative" }
        val source = record.sources[sourceId]
        if (source != null && source.consecutiveFailures >= SIGNED_SOURCE_FAILURES) return true
        val since = lastVerifiedAtMillis(record, sourceId) ?: return false
        return nowMillis > saturatingAdd(since, signedSourceFailingAfterMillis)
    }

    /**
     * When [record] last had verified data from [sourceId]: the source's `lastVerifiedAtMillis`, else the seed's
     * install; null when nothing verified (`RevoktState.signedSourceFailingSinceMillis`, B37).
     */
    fun lastVerifiedAtMillis(
        record: UpdaterRecord,
        sourceId: String?,
    ): Long? = record.sources[sourceId]?.lastVerifiedAtMillis ?: record.seedInstalledAtMillis

    /** now + the server's wait when there is one, else now + [computed], else none; each wait at most `MAX_BACKOFF`. */
    private fun backoffUntil(
        nowMillis: Long,
        serverBackoffMillis: Long?,
        computed: Long?,
    ): Long? {
        val wait = serverBackoffMillis ?: computed ?: return null
        return saturatingAdd(nowMillis, minOf(wait, RevoktLimits.MAX_BACKOFF))
    }
}
