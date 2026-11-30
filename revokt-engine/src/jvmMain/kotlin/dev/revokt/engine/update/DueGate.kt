// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.RevoktLimits
import kotlin.random.Random

/**
 * The due-time gate of spec §5.1 over the stored successes, pure: an automatic sync trigger (the schedule, the start
 * task's first sync, the worker, the observer) is skipped when `now − s` is in `[0, POLL_INTERVAL − 1 h)`, `s` being
 * the earliest `datasetLastSuccessAtMillis` (§6.5) of the datasets synced and 1 h the worker's flex. A dataset whose
 * success is absent or unreadable (null), and an `s` after `now`, leave the trigger due. The runtime adds the
 * store-step conditions (the read unresolved, no `live` served) and reads the successes.
 *
 * Firefox's `UpdateTimerManager` fires a timer at its persisted last fire time plus the interval and treats a last
 * fire time in the future as due; revokt keys on the last success instead, so after a failure the triggers stay due
 * and the failure backoff (§7.1) paces them. upki leaves the schedule to its packager.
 */
internal object DueGate {
    /** The worker's WorkManager flex: a trigger this much before the interval is still due. */
    const val FLEX_MILLIS: Long = 60L * 60 * 1_000

    /** How old the earliest success must be for a trigger to be due: `POLL_INTERVAL − FLEX_MILLIS`, 5 h. */
    val DUE_AFTER_MILLIS: Long = RevoktLimits.POLL_INTERVAL - FLEX_MILLIS

    /** The gate's `s`: the earliest of [successes], one per dataset synced; null when any is null, or there are none. */
    fun earliest(successes: Collection<Long?>): Long? {
        if (successes.isEmpty() || successes.any { it == null }) return null
        return successes.minOf { checkNotNull(it) }
    }

    /** Whether a trigger at [nowMillis] is skipped after the earliest success [s] (null: none readable, so due). */
    fun skips(
        s: Long?,
        nowMillis: Long,
    ): Boolean {
        if (s == null || s > nowMillis) return false
        val age = nowMillis - s
        // A negative age overflowed (s far in the past): due.
        return age in 0 until DUE_AFTER_MILLIS
    }

    /** When the schedule syncs after a trigger the gate skipped: `s + POLL_INTERVAL` plus the jitter from [random]. */
    fun nextAtMillis(
        s: Long,
        random: Random,
    ): Long = saturatingAdd(s, RevoktLimits.POLL_INTERVAL + PollSchedule.jitterMillis(random))
}
