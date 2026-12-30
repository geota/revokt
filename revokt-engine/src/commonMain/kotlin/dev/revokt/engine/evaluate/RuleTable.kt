// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.Layer
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.Rule
import dev.revokt.RuleClass
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.policy.firedRule
import okio.ByteString

/**
 * Everything a rule's predicate reads (spec §5.1 decision step 8: "rules fire from the path status, the CRLite
 * results, the `DataState`s and an exemption that throws"), as plain data:
 * - [pathStatus], `NOT_WALKED` when the evaluation did not reach the walk;
 * - [crliteResults], one per evaluated leaf-issuer key in `issuerSpkiSha256s` order, and [crlitePublished], whether
 *   the snapshot held a CRLite generation (an engine's `NO_DATA` is then its error, §4);
 * - [dataStates], whose `firedRules` the data-rule rows have already filled;
 * - [boundaryError] and [exemptionError], whether the catch boundary caught a throw and whether an exemption threw;
 * - [pathRules], the path-level evidence rules (L1/L2, `DISTRUST_CONDITION`) with a hit on a presented certificate, or on an
 *   anchor that issued one, when no path was found
 *   (onecrl.md §4 "With no path"), or on `Verdict.path` once the path aggregation found no
 *   clean path (onecrl.md §4 "Aggregation"); empty when a path is clean or no L1/L2 dataset has a generation. After
 *   step 8's `NOT_DER` (B177) those fired before it, with no path reported, and the rule of the status it
 *   replaced, `PARSE_FAILED` or `PATH_BUDGET_EXCEEDED`;
 * - [crliteKeys], the key each of [crliteResults] answered for, and [preloadKeys], the preload keys of the set the
 *   decision's index holds, null when it holds none: the `NOT_ENROLLED` split (spec §7.4);
 * - [mtc], whether the reported path is an MTC path (spec §5.1 step 3), for which CRLite is not asked;
 * - [conditionUnchecked], whether the policy has a condition and no reported path was tested in full with it (spec §4.1);
 * - [distrustAfterUnchecked], whether the distrust dates are loaded and the reported path was not held against them in full
 *   (§4.2); false with no reported path;
 * - [ctRule], the rule the CT layer's answer fires (§5.7), null when it fires none or the layer had nothing to say.
 */
internal data class RuleFacts(
    val pathStatus: PathStatus,
    val crliteResults: List<CrliteQueryResult>,
    val crlitePublished: Boolean,
    val dataStates: Map<Dataset, Finding.DataState>,
    val boundaryError: Boolean,
    val exemptionError: Boolean,
    val pathRules: Set<Rule> = emptySet(),
    val crliteKeys: List<ByteString?> = emptyList(),
    val preloadKeys: Set<ByteString>? = null,
    val mtc: Boolean = false,
    val conditionUnchecked: Boolean = false,
    val distrustAfterUnchecked: Boolean = false,
    val ctRule: Rule? = null,
) {
    /** The rule the path status fires (spec §4 "Status-to-rule mappings"), or null. */
    val pathRule: Rule? get() = pathStatus.firedRule()

    /**
     * The CRLite rules after key aggregation (spec §4 "Key aggregation (L3, M1)"): `REVOKED` alone when any evaluated
     * key is `REVOKED`; otherwise every evaluated key's non-answer or engine error, except on `Budget`
     * (`PATH_BUDGET_EXCEEDED`), where only `REVOKED` fires and the other results are findings only. With no evaluated
     * key nothing fires: no keys is never read as a clean answer, the path status's own rule decides.
     *
     * [M2] The `NOT_ENROLLED` split (spec §7.4, decision step 8): while the decision's index holds a preload set, a key's
     * `NOT_ENROLLED` fires `NOT_ENROLLED` when the key is among [preloadKeys] and `ISSUER_UNKNOWN_TO_MOZILLA` otherwise,
     * never both for one key; with no set held it fires `NOT_ENROLLED`.
     */
    val crliteRules: Set<Rule>
        get() {
            val fired =
                crliteResults.withIndex().mapNotNullTo(HashSet()) { (i, result) ->
                    val rule = result.firedRule(crlitePublished)
                    val keys = preloadKeys
                    if (rule == Rule.NOT_ENROLLED && keys != null && crliteKeys.getOrNull(i) !in keys) {
                        Rule.ISSUER_UNKNOWN_TO_MOZILLA
                    } else {
                        rule
                    }
                }
            return when {
                Rule.REVOKED in fired -> setOf(Rule.REVOKED)
                pathStatus == PathStatus.PATH_BUDGET_EXCEEDED -> emptySet()
                else -> fired
            }
        }

    /** Whether [rule] fired for any dataset. */
    fun dataRule(rule: Rule): Boolean = dataStates.values.any { rule in it.firedRules }
}

/**
 * One rule's row (spec §4, §8): the predicate over [RuleFacts] that fires [rule]. Its class, layer and exemptable flag
 * are the rule's own, and its outcome is the policy's, so a row is the whole definition of a rule's evaluation, and a
 * later rule (M2's layers) is one more row.
 */
internal class RuleRow(
    val rule: Rule,
    val fires: (RuleFacts) -> Boolean,
) {
    val ruleClass: RuleClass get() = rule.ruleClass

    val layer: Layer? get() = rule.layer

    val exemptable: Boolean get() = rule.exemptable
}

/** A rule that fired and the outcome the policy maps it to, before any exemption runs. */
internal data class FiredRule(
    val rule: Rule,
    val outcome: Outcome,
)

/**
 * The rule table: one row per `Rule`, in `Rule.PRECEDENCE` order (spec §4 "Status-to-rule mappings", "Key
 * aggregation", "Path aggregation", "Data rules"; §8 "Produced by"). `ENGINE_ERROR` has its three producers (§5.5): an
 * engine result, the catch boundary and an exemption that throws. `ISSUER_UNKNOWN_TO_MOZILLA` fires from a CRLite
 * answer, the `NOT_ENROLLED` split by the preload keys (§7.4).
 */
internal val RULE_TABLE: List<RuleRow> =
    listOf(
        RuleRow(Rule.REVOKED) { Rule.REVOKED in it.crliteRules },
        RuleRow(Rule.DENYLIST) { Rule.DENYLIST in it.pathRules },
        RuleRow(Rule.ONECRL) { Rule.ONECRL in it.pathRules },
        RuleRow(Rule.CRLSET) { Rule.CRLSET in it.pathRules },
        RuleRow(Rule.DISTRUST_CONDITION) { Rule.DISTRUST_CONDITION in it.pathRules },
        RuleRow(Rule.DISTRUST_AFTER) { Rule.DISTRUST_AFTER in it.pathRules },
        RuleRow(Rule.CT_NOT_MET) { it.ctRule == Rule.CT_NOT_MET },
        RuleRow(Rule.PATH_BUDGET_EXCEEDED) {
            it.pathRule == Rule.PATH_BUDGET_EXCEEDED || Rule.PATH_BUDGET_EXCEEDED in it.pathRules
        },
        RuleRow(Rule.NO_DATA) { it.dataRule(Rule.NO_DATA) },
        RuleRow(Rule.ENGINE_ERROR) { Rule.ENGINE_ERROR in it.crliteRules || it.boundaryError || it.exemptionError },
        RuleRow(Rule.PARSE_FAILED) { it.pathRule == Rule.PARSE_FAILED || Rule.PARSE_FAILED in it.pathRules },
        RuleRow(Rule.NO_ISSUER) { it.pathRule == Rule.NO_ISSUER },
        RuleRow(Rule.NOT_DER) { it.pathRule == Rule.NOT_DER },
        RuleRow(Rule.DISTRUST_CONDITION_UNCHECKED) { it.conditionUnchecked },
        RuleRow(Rule.DISTRUST_AFTER_UNCHECKED) {
            it.distrustAfterUnchecked ||
                Rule.DISTRUST_AFTER_UNCHECKED in it.pathRules
        },
        RuleRow(Rule.NOT_ENROLLED) { Rule.NOT_ENROLLED in it.crliteRules },
        RuleRow(Rule.NO_SCTS) { Rule.NO_SCTS in it.crliteRules },
        RuleRow(Rule.NOT_COVERED) { Rule.NOT_COVERED in it.crliteRules },
        RuleRow(Rule.ISSUER_UNKNOWN_TO_MOZILLA) { Rule.ISSUER_UNKNOWN_TO_MOZILLA in it.crliteRules },
        RuleRow(Rule.MTC_UNCHECKED) { it.mtc },
        RuleRow(Rule.CT_UNVERIFIED) { it.ctRule == Rule.CT_UNVERIFIED },
        RuleRow(Rule.CT_LIST_UNUSABLE) { it.ctRule == Rule.CT_LIST_UNUSABLE },
        RuleRow(Rule.STALE) { it.dataRule(Rule.STALE) },
    )

/**
 * The rules [facts] fire, each with [policy]'s outcome, in `Rule.PRECEDENCE` order: the explicit intermediate result
 * of decision step 8, before exemptions and the final outcome (spec §5.1).
 */
internal fun fire(
    facts: RuleFacts,
    policy: PolicyForm,
): List<FiredRule> = RULE_TABLE.filter { it.fires(facts) }.map { FiredRule(it.rule, policy.outcome(it.rule)) }

/**
 * `Verdict.rejectingRule` (spec §4, §5.1 decision step 8): the first of [fired] whose outcome is `REJECT` and that is not in
 * [exempted], in `Rule.PRECEDENCE` order whatever order [fired] is in; null when there is none, an `Accepted` verdict.
 */
internal fun rejectingRule(
    fired: List<FiredRule>,
    exempted: Set<Rule>,
): Rule? {
    val rejecting = fired.filter { it.outcome == Outcome.REJECT && it.rule !in exempted }.mapTo(HashSet()) { it.rule }
    return Rule.PRECEDENCE.firstOrNull { it in rejecting }
}
