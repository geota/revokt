// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import dev.revokt.CtStatus
import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.Layer
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.engine.ct.CtEvidence
import dev.revokt.engine.ct.SctJudge
import dev.revokt.engine.ct.SctSignatures
import dev.revokt.engine.walker.AnchorOrigin
import dev.revokt.engine.walker.PathDecision

/** The CT layer's answer for one reported path (spec §5.7 "The decision"); [evidence] is null with no usable list. */
internal class CtResult(
    private val status: CtStatus,
    private val evidence: CtEvidence? = null,
) {
    /** The rule the status fires, null for `MET`. */
    val rule: Rule?
        get() =
            when (status) {
                CtStatus.MET -> null
                CtStatus.NOT_MET -> Rule.CT_NOT_MET
                CtStatus.LIST_UNUSABLE -> Rule.CT_LIST_UNUSABLE
                CtStatus.SCT_NOT_JUDGED, CtStatus.TLS_SCTS_NOT_OBSERVED -> Rule.CT_UNVERIFIED
            }

    /** The `Finding.Ct`, then one finding for each different failure of the verifier. */
    val findings: List<Finding>
        get() =
            buildList {
                add(
                    Finding.Ct
                        .Builder()
                        .status(status)
                        .unjudged(evidence?.unjudged.orEmpty())
                        .build(),
                )
                evidence
                    ?.failures
                    .orEmpty()
                    .map { it.error }
                    .distinct()
                    .forEach { add(failure(it)) }
            }

    /** The verifier threw [error], or answered `UNSUPPORTED` when that is null. */
    private fun failure(error: String?): Finding =
        if (error != null) {
            Finding.VerifierError.of(SctSignatures.ECDSA_WITH_SHA256_OID, error, Layer.CT)
        } else {
            Finding.UnsupportedAlgorithm
                .Builder()
                .oid(SctSignatures.ECDSA_WITH_SHA256_OID)
                .where(Layer.CT)
                .outcomeDepended(status == CtStatus.SCT_NOT_JUDGED)
                .build()
        }
}

/**
 * The CT layer (L4, spec §5.7 "The decision") over the path [decision] reports, or reported before a path that
 * is not strict DER took its place ([Layered.judged]), which it never changes; null where CT
 * says nothing. [signatures] are the evaluation's answers, which its shadow shares.
 */
internal fun ctLayer(
    decision: PathDecision,
    input: EvaluationInput,
    nowMillis: Long,
    signatures: Lazy<SctSignatures>,
): CtResult? {
    val generation = input.snapshot.datasets[Dataset.CT_LOGS] ?: return null
    val terminal = decision.detail.terminalKind
    return when {
        terminal == null || decision.mtc -> null
        terminal == TerminalKind.ANCHOR && decision.endsAtAddedRoot(input) -> null
        generation.ctLogs == null && generation.pending -> null
        else -> judged(decision, input, nowMillis, signatures)
    }
}

/**
 * Only a root known to be the user's or the app's is excused, never one of unknown origin (spec §4.1), and only on a path in
 * date: the server chooses which expired certificates it sends, and with them the root.
 */
private fun PathDecision.endsAtAddedRoot(input: EvaluationInput): Boolean =
    inDate && input.origins.value.of(reportedPath.last()) == AnchorOrigin.ADDED

private fun judged(
    decision: PathDecision,
    input: EvaluationInput,
    nowMillis: Long,
    signatures: Lazy<SctSignatures>,
): CtResult {
    val list = input.snapshot.usableCtLogs(nowMillis) ?: return CtResult(CtStatus.LIST_UNUSABLE)
    val leaf = checkNotNull(decision.parses.first()) { "a reported path has a leaf that was read" }
    val tls = input.tlsScts
    val judge = SctJudge(list, nowMillis, signatures.value)
    val evidence = CtEvidence.of(leaf, decision.reportedPath, tls?.toByteArray(), judge)
    val status =
        when {
            evidence.met -> CtStatus.MET
            evidence.couldMeet -> CtStatus.SCT_NOT_JUDGED
            tls == null -> CtStatus.TLS_SCTS_NOT_OBSERVED
            else -> CtStatus.NOT_MET
        }
    return CtResult(status, evidence)
}
