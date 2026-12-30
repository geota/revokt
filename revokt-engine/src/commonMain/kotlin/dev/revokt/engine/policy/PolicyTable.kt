// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.policy

import dev.revokt.Dataset
import dev.revokt.Outcome
import dev.revokt.Rule

/** The two presets of spec §8. */
internal enum class Preset { DEFAULT, STRICT }

/**
 * A dataset's staleness thresholds (spec §8): [staleAfterMillis] is the loud flag only (`DataState.stale`), and
 * [rejectStaleAfterMillis] the only threshold at which `Rule.STALE` fires; null means it never fires.
 */
internal data class StalenessTable(
    val staleAfterMillis: Long,
    val rejectStaleAfterMillis: Long?,
)

/**
 * One preset as spec §8 tabulates it: an outcome for every rule, the required datasets, the staleness map and
 * `signedSourceFailingAfter`, all in milliseconds. The public `RevoktPolicy` (0.2) wraps it.
 */
internal class PresetTable(
    private val outcomes: Map<Rule, Outcome>,
    val requiredDatasets: Set<Dataset>,
    val staleness: Map<Dataset, StalenessTable>,
    val signedSourceFailingAfterMillis: Long,
) {
    fun outcome(rule: Rule): Outcome = outcomes.getValue(rule)
}

/**
 * The preset table of spec §8 and the per-rule columns the growability golden fixture carries besides `Rule`'s own
 * (spec §4 "Growability contract"): the "empty path" mark, the minor that introduced each rule and the minor in which
 * a preset's outcome flipped from `ALLOW` to `REJECT`.
 */
internal object PolicyTable {
    private const val DAY_MILLIS = 24L * 60 * 60 * 1_000

    /**
     * `DEFAULT` rejects only the evidence (the path rules' included, onecrl.md §5), the budget,
     * missing data, a chain that is not strict DER and what a policy's condition could not test. `STALE` never fires in
     * it, and allows (spec revision 47): setting a `rejectStaleAfter` makes it fire and report, and rejecting takes
     * `rule(…, REJECT)` as well.
     */
    private fun defaultOutcome(rule: Rule): Outcome =
        when (rule) {
            Rule.REVOKED, Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET, Rule.DISTRUST_CONDITION, Rule.DISTRUST_AFTER,
            Rule.PATH_BUDGET_EXCEEDED, Rule.NO_DATA, Rule.NOT_DER, Rule.DISTRUST_CONDITION_UNCHECKED,
            -> Outcome.REJECT

            Rule.ENGINE_ERROR, Rule.PARSE_FAILED, Rule.NO_ISSUER, Rule.DISTRUST_AFTER_UNCHECKED, Rule.NOT_ENROLLED,
            Rule.NO_SCTS, Rule.NOT_COVERED, Rule.ISSUER_UNKNOWN_TO_MOZILLA, Rule.MTC_UNCHECKED, Rule.CT_NOT_MET,
            Rule.CT_UNVERIFIED, Rule.CT_LIST_UNUSABLE, Rule.STALE,
            -> Outcome.ALLOW
        }

    /** `STRICT` rejects everything but `NOT_COVERED`, the coverage gap every preset leaves unchecked. */
    private fun strictOutcome(rule: Rule): Outcome =
        when (rule) {
            Rule.NOT_COVERED -> Outcome.ALLOW

            Rule.REVOKED, Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET, Rule.DISTRUST_CONDITION, Rule.DISTRUST_AFTER,
            Rule.PATH_BUDGET_EXCEEDED, Rule.NO_DATA, Rule.ENGINE_ERROR, Rule.PARSE_FAILED, Rule.NO_ISSUER, Rule.NOT_DER,
            Rule.DISTRUST_CONDITION_UNCHECKED, Rule.DISTRUST_AFTER_UNCHECKED, Rule.NOT_ENROLLED, Rule.NO_SCTS,
            Rule.ISSUER_UNKNOWN_TO_MOZILLA, Rule.MTC_UNCHECKED, Rule.CT_NOT_MET, Rule.CT_UNVERIFIED,
            Rule.CT_LIST_UNUSABLE, Rule.STALE,
            -> Outcome.REJECT
        }

    val DEFAULT: PresetTable =
        PresetTable(
            outcomes = Rule.entries.associateWith(::defaultOutcome),
            requiredDatasets = setOf(Dataset.CRLITE),
            staleness = mapOf(Dataset.CRLITE to StalenessTable(3 * DAY_MILLIS, null)),
            signedSourceFailingAfterMillis = DAY_MILLIS,
        )

    val STRICT: PresetTable =
        PresetTable(
            outcomes = Rule.entries.associateWith(::strictOutcome),
            requiredDatasets = setOf(Dataset.CRLITE),
            staleness = mapOf(Dataset.CRLITE to StalenessTable(3 * DAY_MILLIS, 30 * DAY_MILLIS)),
            signedSourceFailingAfterMillis = DAY_MILLIS,
        )

    fun preset(preset: Preset): PresetTable =
        when (preset) {
            Preset.DEFAULT -> DEFAULT
            Preset.STRICT -> STRICT
        }

    /**
     * The rules marked "empty path" in the spec §8 table: they fire where revokt sees no anchor, or not one it can
     * vouch for, so `anchorIn` has nothing to match and `exemptAnchors` skips them.
     */
    val EMPTY_PATH: Set<Rule> = setOf(Rule.NO_ISSUER, Rule.DISTRUST_AFTER_UNCHECKED)

    /**
     * The minor that introduced [rule]: every M1 rule is 0.1's, every later one 0.4's. Before 1.0 a rule may enter with
     * `REJECT` and no `ALLOW` minor, `flippedIn` staying null (onecrl.md §5), as those do in the presets.
     */
    fun introducedIn(rule: Rule): String =
        when (rule) {
            Rule.REVOKED, Rule.PATH_BUDGET_EXCEEDED, Rule.NO_DATA, Rule.ENGINE_ERROR, Rule.PARSE_FAILED,
            Rule.NO_ISSUER, Rule.NOT_DER, Rule.NOT_ENROLLED, Rule.NO_SCTS, Rule.NOT_COVERED, Rule.STALE,
            -> "0.1"

            Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET, Rule.ISSUER_UNKNOWN_TO_MOZILLA, Rule.MTC_UNCHECKED,
            Rule.DISTRUST_CONDITION, Rule.DISTRUST_CONDITION_UNCHECKED, Rule.DISTRUST_AFTER,
            Rule.DISTRUST_AFTER_UNCHECKED, Rule.CT_NOT_MET, Rule.CT_UNVERIFIED, Rule.CT_LIST_UNUSABLE,
            -> "0.4"
        }

    /**
     * The minor being built, `major.minor` of `revokt.version` (a test asserts they agree): the "current minor" of
     * the `flippedIn` grace rules (spec §4 `EVIDENCE_LOWERED_BELOW_PRESET`, `RULE_FLIPPED_THIS_MINOR`).
     */
    val CURRENT_MINOR: String = "0.4"

    /** The one-minor `ALLOW → REJECT` flips made so far, by preset and rule: none yet. */
    private val FLIPPED: Map<Pair<Preset, Rule>, String> = emptyMap()

    /** The minor in which [preset]'s outcome for [rule] flipped from `ALLOW` to `REJECT`; null while none has. */
    fun flippedIn(
        preset: Preset,
        rule: Rule,
    ): String? = FLIPPED[preset to rule]
}
