// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.Rule
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.ageMillis
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.policy.StalenessTable

/**
 * What one data rule reads about one dataset (spec §8 data rules): its published [generation] (null when the snapshot
 * has no entry for it), whether the policy [required] it, its [ageMillis] (null with no generation or no clock read),
 * and the policy's [staleness] entry. Plain data, like every fact a rule reads.
 */
internal class DatasetFacts(
    val dataset: Dataset,
    val generation: DatasetGeneration?,
    val required: Boolean,
    val ageMillis: Long?,
    val staleness: StalenessTable?,
) {
    val generationId: String? get() = generation?.generationId

    val pending: Boolean get() = generation?.pending == true
}

/** One data rule's row (spec §8 data rules): the per-dataset predicate that fires [rule] for a dataset. */
internal class DataRuleRow(
    val rule: Rule,
    val fires: (DatasetFacts) -> Boolean,
)

/**
 * The two data rules, one row each in `Rule.PRECEDENCE` order (spec §4 "Data rules", §8):
 * - `NO_DATA` for a required dataset with no generation that is not `pending` (never with a generation installed from
 *   a seed, §5.1 decision step 7);
 * - `STALE` for a dataset with a staleness entry whose `rejectStaleAfter` is set, when `ageMillis > rejectStaleAfter`
 *   and, for a `fromSeed` generation, the persisted seed gate is open (a sync attempt has completed since the seed
 *   install, or no fetching source is configured).
 *
 * Every generation is Mozilla-signed (#218 cut the mirror and system-cache sources), so age is the only data-quality
 * dimension.
 */
internal val DATA_RULES: List<DataRuleRow> =
    listOf(
        DataRuleRow(Rule.NO_DATA) { it.required && it.generationId == null && !it.pending },
        DataRuleRow(Rule.STALE) { f ->
            val reject = f.staleness?.rejectStaleAfterMillis
            val age = f.ageMillis
            val gateOpen = f.generation?.let { !it.fromSeed || it.staleGateOpen } == true
            reject != null && age != null && age > reject && gateOpen
        },
    )

/**
 * The data states of one verdict (spec §4 `Verdict.dataStates`, §5.1 decision step 7, §8): one per dataset that
 * [policy] requires or [snapshot] holds (the datasets a layer consults), in `Dataset` order, computed before decision
 * step 1 so they are on every verdict whatever the path or any exception. [nowMillis] is the evaluation's one clock
 * read, null when the clock threw: then no age is known, so nothing is stale and `STALE` cannot fire, while `NO_DATA`
 * which needs no time, still does.
 *
 * `ageMillis = now − sourceTimestampMillis`, clamped at 0 (a signed timestamp ahead of the local clock, §4);
 * `stale` is `ageMillis > staleAfter` for a dataset with a staleness entry, the loud flag that fires no rule; `firedRules` is
 * what [DATA_RULES] fire. A required dataset the snapshot does not hold has no generation and is not pending.
 * `INTERMEDIATES` is read from [intermediates], the generation of the set the decision's index holds, not from
 * [snapshot] (spec §7.4 "The preload set"; `EvaluationInput.intermediates`).
 */
internal fun dataStates(
    snapshot: GenerationSnapshot,
    policy: PolicyForm,
    nowMillis: Long?,
    intermediates: DatasetGeneration? = snapshot.datasets[Dataset.INTERMEDIATES],
): Map<Dataset, Finding.DataState> =
    buildMap {
        for (dataset in Dataset.entries) {
            val required = dataset in policy.requiredDatasets
            val generation = if (dataset == Dataset.INTERMEDIATES) intermediates else snapshot.datasets[dataset]
            if (!required && generation == null) continue
            val timestamp = generation?.sourceTimestampMillis
            val age = if (timestamp == null || nowMillis == null) null else ageMillis(timestamp, nowMillis)
            val staleness = policy.staleness(dataset)
            val facts = DatasetFacts(dataset, generation, required, age, staleness)
            put(
                dataset,
                Finding.DataState
                    .Builder()
                    .dataset(dataset)
                    .generationId(generation?.generationId)
                    .freshness(generation?.freshness)
                    .fromSeed(generation?.fromSeed == true)
                    .sourceTimestampMillis(timestamp)
                    .ageMillis(age)
                    .pending(facts.pending)
                    .seedFormat(generation?.seedFormat)
                    .stale(staleness != null && age != null && age > staleness.staleAfterMillis)
                    .firedRules(DATA_RULES.filter { it.fires(facts) }.mapTo(HashSet()) { it.rule })
                    .build(),
            )
        }
    }
