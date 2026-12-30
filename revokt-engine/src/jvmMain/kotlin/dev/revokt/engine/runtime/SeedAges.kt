// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.PolicyDiagnostic
import dev.revokt.RevoktLogger
import dev.revokt.WarningCode
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.policy.seedPastRejectThreshold
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.safeLog

/**
 * Per dataset, the served seed generation's signed `<ts>` and the clock reading of the step that took it, for
 * `SEED_PAST_REJECT_THRESHOLD` (spec §4, B24): taken by `start()`'s sole-seed install or the start task's store step,
 * `CRLITE`'s and the `ONECRL` part's each on its own (onecrl.md §2). Session-sticky: an entry stays after a sync replaces
 * the seed, and no later clock reading changes it; the code is computed from it under the policy each [diagnostics] call
 * passes, so it follows a policy setter call. No entry for a dataset with no seed generation served.
 */
internal class SeedAges(
    private val logger: RevoktLogger,
    /** The published policy's form, read at each step that notes an age. */
    private val policy: () -> PolicyForm,
) {
    @Volatile
    private var ages: Map<Dataset, LongArray> = emptyMap()

    /**
     * From the generation of [dataset] that [ref] serves: a seed generation's signed `<ts>`, whether this start installed
     * it or an earlier process stored it ([note]); none for a synced generation, even after a pass served a seed
     * generation first. Nothing served decides nothing.
     */
    fun noteServed(
        dataset: Dataset,
        ref: SnapshotRef,
        nowMillis: () -> Long,
    ) {
        val at = seedTimestamp(dataset, ref) ?: return
        note(mapOf(dataset to longArrayOf(at, nowMillis())))
    }

    /** [noteServed] for each dataset of [readAt] at its clock reading there. */
    fun noteServed(
        ref: SnapshotRef,
        readAt: Map<Dataset, Long>,
    ) {
        val noted = LinkedHashMap<Dataset, LongArray>()
        for ((dataset, now) in readAt) seedTimestamp(dataset, ref)?.let { noted[dataset] = longArrayOf(it, now) }
        note(noted)
    }

    /** The signed `<ts>` of [dataset]'s seed generation on [ref]; null when [ref] serves none. */
    private fun seedTimestamp(
        dataset: Dataset,
        ref: SnapshotRef,
    ): Long? {
        val served = ref.snapshot.datasets[dataset]
        if (served?.generationId == null) return null
        // The signed <ts>: a LAST_VERIFIED_POLL generation's sourceTimestampMillis is its last verified poll (#567).
        return served.signedTimestamp?.takeIf { served.fromSeed }
    }

    /**
     * Decides `SEED_PAST_REJECT_THRESHOLD` for each of [noted], a seed generation's signed `<ts>` and the clock reading:
     * every one kept before any is logged, so a logger that throws loses none.
     */
    private fun note(noted: Map<Dataset, LongArray>) {
        ages = ages + noted
        for ((dataset, age) in noted) {
            seedPastRejectThreshold(policy(), dataset, age[0], age[1]).forEach {
                logger.safeLog(LogLevel.WARN, "${it.code}: ${it.message}")
            }
        }
    }

    /** `SEED_PAST_REJECT_THRESHOLD` under [policy], in `Dataset` order, at each dataset's measured age. */
    fun diagnostics(policy: PolicyForm): List<PolicyDiagnostic> {
        val now = ages
        return Dataset.entries.flatMap { d ->
            now[d]?.let { seedPastRejectThreshold(policy, d, it[0], it[1]) }.orEmpty()
        }
    }
}

/**
 * `resetStoredData()`'s clock, [nowMillis], with each part's last reading kept for its seed age, so that noting one reads no
 * clock that could throw once the swap committed.
 */
internal class PartClocks(
    private val nowMillis: () -> Long,
) {
    private val readAt = LinkedHashMap<Dataset, Long>()

    fun of(dataset: Dataset): () -> Long = { nowMillis().also { readAt[dataset] = it } }

    /** Notes in [ages] the age of each part read, off [published], never off the reset's private reference. */
    fun note(
        ages: SeedAges,
        published: SnapshotRef,
    ) = ages.noteServed(published, readAt)
}

/**
 * In the sole-seed configuration, after the start task's store step: each of [sole], a dataset whose seed is its only
 * local source and whose part the start task loaded, that [snapshot] holds no generation of (spec §4 S bullet: a stored
 * `live` that passes Load's steps 1 and 2 but not 3 or 4 beside a seed that does not install, or a store read that threw
 * and stays unresolved) is logged at `ERROR`, naming `SEED_UNREADABLE` and `NO_DATA`, since `start()` has returned, and
 * `SEED_UNREADABLE` is kept in [sticky] for `RevoktState.warnings` with that dataset, beside its `generationId == null`
 * and `pending == false` (the triple `NO_DATA_AT_FLIP` reads). Not while the loader thread is interrupted: `close()` is
 * stopping it, and the reference is about to be cleared.
 */
internal fun reportNoData(
    sole: List<Dataset>,
    snapshot: SnapshotRef,
    logger: RevoktLogger,
    sticky: StickyWarnings,
) {
    if (Thread.currentThread().isInterrupted) return
    for (dataset in sole) {
        if (snapshot.snapshot.datasets[dataset]?.generationId != null) continue
        val message =
            "the start task left no $dataset generation (the stored one does not load or its read failed, and " +
                "the seed does not install), so NO_DATA rejects every handshake until one installs (spec §4)"
        logger.safeLog(LogLevel.ERROR, "${WarningCode.SEED_UNREADABLE}: $message")
        sticky.add(WarningCode.SEED_UNREADABLE, dataset, message)
    }
}
