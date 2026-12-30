// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.generation

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.engine.ct.CtLogList
import dev.revokt.engine.distrust.DistrustFile
import dev.revokt.engine.preload.PreloadSet

/**
 * What the loader publishes for handshakes to read (spec §3 "Purity gate", §5.1 flow step 2): one immutable value
 * behind one `@Volatile` reference, whose only writers are the loader dispatcher and, in the sole-seed synchronous path
 * of §4 S, the `start()` caller before any loader task exists. A handshake reads it once and threads it through the
 * walk, the CRLite queries and the data rules, so the store is never read on the handshake path and every answer of one
 * evaluation is one generation's.
 *
 * [generationEpoch] is the diagnostic generation epoch (spec §6.5 install order, §8): it advances on every install and when
 * a dataset leaves `pending` without a generation. Process-local, never persisted.
 */
internal class GenerationSnapshot(
    val generationEpoch: Long,
    datasets: Map<Dataset, DatasetGeneration>,
) {
    /** One entry per configured dataset. */
    val datasets: Map<Dataset, DatasetGeneration> = buildMap { putAll(datasets) }

    init {
        // Two-way (onecrl.md §4 "Where it runs"): an L1/L2 dataset with a generation is tested, so it carries its
        // evidence, and nothing else does. A generation published without it would test nothing and fail open.
        for ((dataset, generation) in this.datasets) {
            val layer = dataset in PATH_LAYER_RULES
            val live = generation.generationId != null
            require(generation.pathEvidence == null || layer) {
                "$dataset is not an L1/L2 dataset, so it has no path evidence"
            }
            require(generation.pathEvidence == null || live) { "$dataset has path evidence without a generation" }
            require(generation.pathEvidence != null || !layer || !live) {
                "$dataset has a generation without the path evidence the L1/L2 layer tests it with"
            }
            // Two-way (spec §4.2): a DISTRUST_AFTER generation is its dates, which nothing else carries. One published without
            // them would look loaded and test nothing.
            require((dataset == Dataset.DISTRUST_AFTER && live) == (generation.dates != null)) {
                "$dataset: distrust dates are set exactly on a live DISTRUST_AFTER generation"
            }
            // Two-way (ct-logs.md): a CT_LOGS generation is its list, which nothing else carries.
            require((dataset == Dataset.CT_LOGS && live) == (generation.ctLogs != null)) {
                "$dataset: a log list is set exactly on a live CT_LOGS generation"
            }
            // Two-way too (§7.1): a LAST_VERIFIED_POLL generation's floor, UNCHANGED and _since read its signed <ts>, so
            // one published without it would read as no generation loaded and drop the rollback floor.
            val polled = generation.freshness == Freshness.LAST_VERIFIED_POLL && live
            require(polled == (generation.signedTimestampMillis != null)) {
                "$dataset: a signed <ts> is set exactly on a LAST_VERIFIED_POLL generation"
            }
            // Two-way (intermediates.md "The preload set"): an INTERMEDIATES generation is its preload set, built by
            // Load's step 4, and nothing else carries one.
            val preloads = dataset == Dataset.INTERMEDIATES && live
            require(preloads == (generation.preload != null)) {
                "$dataset: a preload set is set exactly on a live INTERMEDIATES generation"
            }
            require(generation.preload == null || generation.preload.generationId == generation.generationId) {
                "$dataset: the preload set is another generation's"
            }
            // Two-way (spec §3.2 "Ownership"): a CRLITE generation is the handle its queries go to, and nothing else
            // carries one. One published without it could only be answered by some other generation.
            val queried = dataset == Dataset.CRLITE && live
            require(queried == (generation.crlite != null)) {
                "$dataset: a queryable generation is set exactly on a live CRLITE generation"
            }
            require(generation.crlite == null || generation.crlite.generationId == generation.generationId) {
                "$dataset: the queryable generation is another generation's"
            }
        }
    }

    /** The `CRLITE` generation this snapshot's evaluations query, null when it holds none. */
    val crlite: CrliteHandle? get() = datasets[Dataset.CRLITE]?.crlite

    /** [crlite]'s coverage end, null with no `CRLITE` generation or when the engine cannot tell. */
    val coverageEndMillis: Long? get() = crlite?.coverageEndMillis

    /** The distrust dates of roots (spec §4.2), null with no `DISTRUST_AFTER` generation: then nothing asks for them. */
    val dates: DistrustFile? get() = datasets[Dataset.DISTRUST_AFTER]?.dates

    /**
     * The Certificate Transparency log list while it is usable at [nowMillis] (ct-logs.md "Freshness"): under 70 days
     * since the last verified poll, 0 when the clock is behind it. Null when it is older, or with no `CT_LOGS` generation.
     */
    fun usableCtLogs(nowMillis: Long): CtLogList? {
        val generation = datasets[Dataset.CT_LOGS] ?: return null
        val polled = generation.sourceTimestampMillis ?: return null
        return generation.ctLogs.takeIf { ageMillis(polled, nowMillis) < CtLogList.UNUSABLE_AT_MILLIS }
    }

    /**
     * The L1/L2 datasets the path layer tests (onecrl.md §4 "Where it runs"): each one with a generation, with its
     * [PathEvidence], in `Rule.PRECEDENCE` order of their rules. A dataset with no generation tests nothing.
     */
    val pathEvidence: Map<Dataset, PathEvidence> =
        this.datasets.let { held ->
            buildMap { for (dataset in PATH_LAYER_RULES.keys) held[dataset]?.pathEvidence?.let { put(dataset, it) } }
        }

    override fun equals(other: Any?): Boolean =
        other is GenerationSnapshot &&
            generationEpoch == other.generationEpoch &&
            datasets == other.datasets

    override fun hashCode(): Int = listOf(generationEpoch, datasets).hashCode()

    override fun toString(): String = "GenerationSnapshot(generationEpoch=$generationEpoch, datasets=$datasets)"
}

/**
 * One dataset's published generation, the inputs of its `Finding.DataState` (spec §4, §8 data rules) other than the
 * age, which the handshake computes from its own clock read; [generationId] is null when the dataset has none.
 *
 * - [pending]: the start task has neither installed a generation for this dataset nor ended: the seed step, then the first
 *   sync with a fetching source (in-process).
 * - [staleGateOpen]: §8's persisted `STALE` gate for a seed generation, evaluated by the loader when it writes
 *   `updater.json` (`datasetLastAttemptAtMillis ≥ seedInstalledAtMillis`, or no fetching source), so the handshake
 *   never reads the store. Read only when [fromSeed].
 * - [generationFile]: the name of the stored generation file the engine was given this generation from (spec §6.5: the
 *   loader keeps the served generation's name beside the snapshot), null when it has none. A hash name cannot be
 *   derived from [generationId], so the next install's `previous`, the delta base and a retried flip read it here.
 * - [signedTimestampMillis]: a `LAST_VERIFIED_POLL` dataset's signed `<ts>`, its [sourceTimestampMillis] being the time
 *   of its last verified poll (intermediates.md "Freshness"); null for every other dataset, whose
 *   [sourceTimestampMillis] is its `<ts>`. [signedTimestamp] is what the rollback floor, `UNCHANGED` and `_since` read.
 * - [pathEvidence]: an L1/L2 dataset's matcher over this generation (onecrl.md §4): set exactly when the dataset is
 *   L1/L2 and [generationId] is set, which [GenerationSnapshot] checks. It lives on the generation so that a
 *   republication carrying the generation carries its evidence, and an install replacing it replaces both.
 * - [preload]: an `INTERMEDIATES` generation's preload set (intermediates.md "The preload set"), built by Load's step
 *   4: set exactly when the dataset is `INTERMEDIATES` and [generationId] is set, which [GenerationSnapshot] checks.
 * - [crlite]: a `CRLITE` generation's queryable handle and coverage end (spec §3.2): set exactly when the dataset is
 *   `CRLITE` and [generationId] is set, with the same id, which [GenerationSnapshot] checks. A republication carrying
 *   the generation carries its handle, so it prepares nothing and reads no coverage again.
 * - [dates]: a `DISTRUST_AFTER` generation's file (spec §4.2): set exactly when the dataset is `DISTRUST_AFTER` and [generationId] is
 *   set, which [GenerationSnapshot] checks.
 * - [ctLogs]: a `CT_LOGS` generation's list (ct-logs.md): set exactly when the dataset is `CT_LOGS` and [generationId] is
 *   set, which [GenerationSnapshot] checks.
 */
internal data class DatasetGeneration(
    val generationId: String?,
    val freshness: Freshness?,
    val fromSeed: Boolean,
    val sourceTimestampMillis: Long?,
    val seedFormat: Int?,
    val pending: Boolean,
    val staleGateOpen: Boolean,
    val generationFile: String? = null,
    val signedTimestampMillis: Long? = null,
    val pathEvidence: PathEvidence? = null,
    val preload: PreloadSet? = null,
    val crlite: CrliteHandle? = null,
    val dates: DistrustFile? = null,
    val ctLogs: CtLogList? = null,
) {
    /** The generation's signed `<ts>` (spec §7.1), never a `LAST_VERIFIED_POLL` dataset's poll time. */
    val signedTimestamp: Long?
        get() = if (freshness == Freshness.LAST_VERIFIED_POLL) signedTimestampMillis else sourceTimestampMillis
}

/** How long before [nowMillis] [sinceMillis] is: 0 when it is ahead, `Long.MAX_VALUE` when a `Long` does not hold it. */
internal fun ageMillis(
    sinceMillis: Long,
    nowMillis: Long,
): Long {
    if (nowMillis <= sinceMillis) return 0
    val age = nowMillis - sinceMillis
    return if (age < 0) Long.MAX_VALUE else age
}
