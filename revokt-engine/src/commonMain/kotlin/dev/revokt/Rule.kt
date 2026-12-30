// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import kotlin.jvm.JvmField

/**
 * One rule of the spec §8 table, one-to-one with the policy, the status counters and the events (spec §4). Growable.
 * Declaration order is precedence: rules are grouped by class, and a new rule is appended at the end of its class
 * group. `ordinal` is not stable across minors, so persist `name`. [ruleClass], [layer] and [exemptable] are frozen
 * within a major, except that [exemptable] may change from false to true.
 */
public enum class Rule(
    public val ruleClass: RuleClass,
    public val layer: Layer?,
    public val exemptable: Boolean,
) {
    REVOKED(RuleClass.EVIDENCE, Layer.CRLITE, false),

    /** A certificate of the path has its SPKI in the bundled denylist (L1, onecrl.md §3, §4). */
    DENYLIST(RuleClass.EVIDENCE, Layer.DENYLIST, false),

    /** A certificate of the path is listed in OneCRL (L2, onecrl.md §2, §4); exemptable per anchor by `exempt()`. */
    ONECRL(RuleClass.EVIDENCE, Layer.ONECRL, true),

    /** A certificate of the path is listed in the Chrome CRLSet (L2, crlset.md, onecrl.md §4). */
    CRLSET(RuleClass.EVIDENCE, Layer.CRLSET, false),

    /** The policy's [DistrustCondition] distrusts a certificate of the path (spec §4.1); exemptable by `exempt()`. */
    DISTRUST_CONDITION(RuleClass.EVIDENCE, null, true),

    /**
     * The path ends at a root that Mozilla trusts only for certificates issued up to a date, and the leaf was issued
     * after it (L5, spec §4.2); exemptable per anchor by `exempt()`.
     */
    DISTRUST_AFTER(RuleClass.EVIDENCE, Layer.DISTRUST_AFTER, true),

    /**
     * The SCTs of the connection, those of the TLS extension included, do not meet the Certificate Transparency policy,
     * and would not if every one revokt could not judge were good (L4, spec §5.7); exemptable by `exempt()`. revokt's trust managers get none of the TLS extension, so there it is
     * [CT_UNVERIFIED]; a caller that sees them gives them to `EvaluationRequest.Builder.tlsScts`.
     */
    CT_NOT_MET(RuleClass.EVIDENCE, Layer.CT, true),

    PATH_BUDGET_EXCEEDED(RuleClass.UNEVALUABLE, Layer.PATH, false),

    /** Driven by `requiredDatasets`, never by [CrliteQueryResult.NO_DATA]. */
    NO_DATA(RuleClass.UNEVALUABLE, null, true),
    ENGINE_ERROR(RuleClass.UNEVALUABLE, null, false),
    PARSE_FAILED(RuleClass.UNEVALUABLE, Layer.PATH, false),
    NO_ISSUER(RuleClass.UNEVALUABLE, Layer.PATH, true),
    NOT_DER(RuleClass.UNEVALUABLE, Layer.PATH, false),

    /** The policy has a [DistrustCondition], and there is no reported path that was tested in full (spec §4.1). */
    DISTRUST_CONDITION_UNCHECKED(RuleClass.UNEVALUABLE, null, false),

    /**
     * The distrust dates are loaded, and the root or the leaf of the reported path could not be held against them (spec
     * §4.2).
     */
    DISTRUST_AFTER_UNCHECKED(RuleClass.UNEVALUABLE, Layer.DISTRUST_AFTER, true),
    NOT_ENROLLED(RuleClass.NON_ANSWER, Layer.CRLITE, true),
    NO_SCTS(RuleClass.NON_ANSWER, Layer.CRLITE, true),
    NOT_COVERED(RuleClass.NON_ANSWER, Layer.CRLITE, false),

    /** CRLite's `NOT_ENROLLED` for a key outside the preload keys (spec §4, §7.4; intermediates.md). */
    ISSUER_UNKNOWN_TO_MOZILLA(RuleClass.NON_ANSWER, Layer.CRLITE, true),

    /**
     * The certificate is a Merkle Tree Certificate on a path to a Merkle Tree CA the platform trusts, and no source
     * revokt has says whether it is revoked (spec §5.1 "MTC path").
     */
    MTC_UNCHECKED(RuleClass.NON_ANSWER, null, true),

    /**
     * The SCTs revokt saw and verified do not meet the Certificate Transparency policy, and others could: some were not
     * judged, or those of the TLS extension were not observed (L4, spec §5.7). `Finding.Ct` says which.
     */
    CT_UNVERIFIED(RuleClass.NON_ANSWER, Layer.CT, true),

    /** There is no Certificate Transparency log list, or it was last verified 70 days ago or more (L4, spec §5.7). */
    CT_LIST_UNUSABLE(RuleClass.NON_ANSWER, Layer.CT, true),

    STALE(RuleClass.DATA_QUALITY, null, true),
    ;

    public companion object {
        /** The precedence: declaration order. */
        @JvmField public val PRECEDENCE: List<Rule> = entries
    }
}
