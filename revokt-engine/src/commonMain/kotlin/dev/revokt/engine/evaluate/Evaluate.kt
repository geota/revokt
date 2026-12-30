// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.CrliteSct
import dev.revokt.Dataset
import dev.revokt.EngineErrorProducer
import dev.revokt.ExemptionContext
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.PresentedChain
import dev.revokt.RevoktInternalApi
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.engine.ct.SctSignatures
import dev.revokt.engine.generation.CrliteHandle
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.preload.PreloadIndex
import dev.revokt.engine.walker.AnchorOrigins
import dev.revokt.engine.walker.ByteChain
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.SignatureMemo
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.isFatal
import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * One evaluation's inputs besides the engine and the decision (spec §5.1 flow step 2): the [certificates] presented,
 * leaf first; [host] as host' (already normalised, so it is never normalised twice); the [snapshot] and [policy] read
 * once for this handshake; and the chain's [source], which a path the evaluation never reached reports. [preload] is
 * the preload set the index read at flow step 2 holds (spec §7.4 "The preload set"), null when it holds none, and
 * [origins] the roots the platform ships, from the same index (§4.1), read for a condition and for Certificate
 * Transparency. [tlsScts] is the TLS extension's SCT list as received (§5.7), empty when none was sent and null when the
 * caller did not see it, as a trust manager never does.
 *
 * A trust manager's certificates are read from the platform's on demand, by `decide` (spec §5.3), so inside the
 * catch boundary (§5.5).
 */
internal class EvaluationInput(
    val certificates: PresentedCertificates,
    val host: String?,
    val snapshot: GenerationSnapshot,
    val policy: PolicyForm,
    val source: ChainSource = ChainSource.RECONSTRUCTED,
    val preload: PreloadIndex? = null,
    val origins: Lazy<AnchorOrigins> = lazyOf(AnchorOrigins.NONE),
    val tlsScts: ByteString? = null,
) {
    constructor(
        presented: List<ByteArray>,
        host: String?,
        snapshot: GenerationSnapshot,
        policy: PolicyForm,
        source: ChainSource = ChainSource.RECONSTRUCTED,
        preload: PreloadIndex? = null,
        origins: Lazy<AnchorOrigins> = lazyOf(AnchorOrigins.NONE),
        tlsScts: ByteString? = null,
    ) : this(ByteChain(presented), host, snapshot, policy, source, preload, origins, tlsScts)

    /** The path rules [policy] has in force over this evaluation's snapshot (spec §4 "Path aggregation"). */
    fun pathRules(policy: PolicyForm): PathRules {
        val ctLogs = Dataset.CT_LOGS in snapshot.datasets
        return policy.distrustCondition
            ?.let { PathRules(snapshot.pathEvidence, it, origins.value, snapshot.dates, ctLogs, host) }
            ?: PathRules(snapshot.pathEvidence, dates = snapshot.dates, ctLogs = ctLogs)
    }

    /**
     * The `INTERMEDIATES` generation as the index holds it, `Verdict.dataStates[INTERMEDIATES]`'s source (spec §7.4 "The
     * preload set": the state of the set held by the index the decision read), read once, here, at flow step 2, so the
     * enforced verdict and the shadow see the same: the held publication's own latest metadata ([PreloadIndex.latest]),
     * whatever is served by then; with no set held, the served entry when it has no generation (pending or none), else
     * no generation, not pending.
     */
    val intermediates: DatasetGeneration? =
        preload?.latest
            ?: snapshot.datasets[Dataset.INTERMEDIATES].let { served ->
                if (served?.generationId == null) served else NO_GENERATION
            }

    private companion object {
        val NO_GENERATION = DatasetGeneration(null, null, false, null, null, false, false)
    }

    /**
     * The presented chain's bytes for the exemptions' `PresentedChain`: each as `decide` read it, else its encoding as
     * presented, unparsed, so the exemptions parse nothing past step 3's cut (spec §5.1 step 3: `MAX_PRESENTED` bounds
     * parsing); an empty encoding where even that throws (anything but a fatal error).
     */
    val presented: List<ByteArray>
        get() =
            List(certificates.size) { i ->
                @Suppress("TooGenericExceptionCaught") // §5.5's rule: every throwable but a fatal error is caught
                try {
                    certificates.unparsedBytes(i)
                } catch (t: Throwable) {
                    absorb(t)
                    ByteArray(0)
                }
            }
}

/**
 * A verdict and the decision it was computed from; [decision] is null when the boundary caught a throw before it.
 * [answered] is what decision step 7 answered, kept for [shadow] only when the evaluation was asked to keep it (a
 * handshake with a shadow policy set); null otherwise, and when the boundary caught a throw.
 */
internal class Evaluated(
    val verdict: Verdict,
    val decision: PathDecision?,
    private val answered: Answered?,
) {
    /**
     * Decision steps 7 and 8 again under [policy], the shadow policy (spec §4 `shadowPolicy`, §5.1 flow step 3a), over
     * this evaluation's path, its CRLite results and its generation snapshot: no second walk, no second engine query,
     * and the same clock read. When either policy has a distrust condition (§4.1) the two can report different paths,
     * so the path rules run again from the first walk's decision, under [policy]'s condition and fresh budgets, and
     * CRLite is asked only about a key this evaluation did not ask about, and the CT layer runs again with the signature
     * answers of this one (§5.7). [policy]'s own `requiredDatasets`, staleness
     * map, outcomes and exemptions apply, so its data rules are its own. It runs under its own boundary, which covers
     * all of it: a throwing shadow exemption is not exempt and adds a shadow-only `EngineError(EXEMPTION)`; any other
     * throw short of a fatal error (§5.5) adds an `EngineError(BOUNDARY)`, inside step 8 to the rules fired so far,
     * elsewhere to a verdict of `ENGINE_ERROR` alone ([caught]); none of it touches [verdict]. Null, with nothing run,
     * when [verdict] carries `EngineError(BOUNDARY)` or the evaluation kept no answers.
     */
    fun shadow(policy: PolicyForm): Verdict? {
        val a = answered ?: return null
        // §5.5: the shadow's boundary catches Throwable, as the enforced one does.
        @Suppress("TooGenericExceptionCaught")
        return try {
            val start = a.timeSource.markNow()
            val acc = Accumulator(a.engineName)
            if (a.ownPath(policy)) {
                testPaths(a.walked, a.input, policy, acc, CtInputs(a.now, a.signatures), a.crlite)
            } else {
                acc.decision = a.decision
                acc.crlite += a.crlite
                acc.layer = a.layer
                acc.ct = a.ct
            }
            val dataStates = dataStates(a.input.snapshot, policy, a.now, a.input.intermediates)
            decideOutcome(a.input, policy, a.now, dataStates, a.published, acc, start, a.chainOf)
        } catch (t: Throwable) {
            absorb(t)
            caught(a, policy, t)
        }
    }

    /**
     * The shadow verdict of a throw outside step 8's own catch: `ENGINE_ERROR`, `DISTRUST_CONDITION_UNCHECKED` when [policy] has a
     * condition and `DISTRUST_AFTER_UNCHECKED` when the dates are loaded and there is a path, at its outcomes, with the path,
     * the CRLite findings and one `EngineError(BOUNDARY)`; no data states, since computing them may be
     * what threw. For a shadow with a path of its own, the path is the first walk's, with nothing found on it.
     */
    @OptIn(RevoktInternalApi::class)
    private fun caught(
        a: Answered,
        policy: PolicyForm,
        t: Throwable,
    ): Verdict {
        val own = a.ownPath(policy)
        val decision = if (own) a.walked else a.decision
        val path = decision.path
        val error =
            Finding.EngineError
                .Builder()
                .message("caught ${described(t)}")
                .producer(EngineErrorProducer.BOUNDARY)
                .build()
        val answers = if (own) emptyList() else a.crlite
        val crlite = answers.firstOrNull { it.result == CrliteQueryResult.REVOKED } ?: answers.firstOrNull()
        val rules =
            setOfNotNull(
                Rule.ENGINE_ERROR,
                Rule.DISTRUST_CONDITION_UNCHECKED.takeIf { policy.distrustCondition != null },
                Rule.DISTRUST_AFTER_UNCHECKED.takeIf {
                    a.input.snapshot.dates != null && decision.detail.terminalKind != null
                },
            )
        val rule = rejectingRule(rules.map { FiredRule(it, policy.outcome(it)) }, emptySet())
        val hits = if (own) emptyList() else a.layer.hits
        val ct = if (own) emptyList() else a.ct?.findings.orEmpty()
        val findings = listOf(path) + decision.allFindings() + answers + hits + ct + error
        val epoch = a.input.snapshot.generationEpoch
        return if (rule != null) {
            Verdict.Rejected
                .Builder()
                .firedRules(rules)
                .rejectingRule(rule)
                .findings(findings)
                .path(path)
                .crlite(crlite)
                .generationEpoch(epoch)
                .build()
        } else {
            Verdict.Accepted
                .Builder()
                .firedRules(rules)
                .findings(findings)
                .path(path)
                .crlite(crlite)
                .generationEpoch(epoch)
                .build()
        }
    }
}

/**
 * Decision step 7's answers, which a shadow re-reads (spec §5.1 flow step 3a): the [input], the clock read [now], the
 * [decision], its CRLite findings in key order ([crlite]), the path rules' [layer], the decision as it was before any
 * path rule ran ([walked]), the CT layer's answer [ct] with the [signatures] it checked, and whether a generation was
 * [published]; with the engine's name and the seams step 8 needs.
 */
@Suppress("LongParameterList") // What step 7 left, each part read by the shadow.
internal class Answered(
    val input: EvaluationInput,
    val now: Long,
    val decision: PathDecision,
    val walked: PathDecision,
    val crlite: List<Finding.Crlite>,
    val layer: PathLayerResult,
    val ct: CtResult?,
    val signatures: Lazy<SctSignatures>,
    val published: Boolean,
    val engineName: String,
    val timeSource: TimeSource,
    val chainOf: (List<ByteArray>, List<ParsedCertificate?>) -> PresentedChain,
) {
    /**
     * Whether a shadow under [policy] chooses its own path: L1/L2 and the distrust dates never read the policy (onecrl.md
     * §4, spec §4.2), so without a condition on either side the path is the same.
     */
    fun ownPath(policy: PolicyForm): Boolean =
        input.policy.distrustCondition != null || policy.distrustCondition != null
}

/**
 * Decision steps 1 to 8 inside spec §5.5's one catch boundary.
 *
 * - **Data rules, before the boundary:** one guarded read of [clock] (a throw is `ENGINE_ERROR(BOUNDARY)`, never an
 *   escape), then [dataStates] from the snapshot, merged into every verdict whatever happens next.
 * - **Steps 1 to 6:** [decide], given the clock read. A throw reports the path `NOT_WALKED`. A decision with no
 *   leaf-issuer key whose status fires no rule of its own (`FOUND`, `NOT_WALKED`) is the boundary's error, so no keys
 *   is never read as a clean answer.
 * - **Step 8's path rules, L1/L2 and the policy's condition:** [layerPaths] over the decision's found paths
 *   ([foundPaths], with the certificates this evaluation's decision holds), with the snapshot's L1/L2 evidence, and the
 *   re-walk when no found path is clean (onecrl.md §4), or, on `NO_ISSUER` or `PARSE_FAILED` with no path, over the
 *   presented certificates and the anchors that issued one. It has its own guard, so a throw in it leaves step 7 to
 *   run, and a throw in step 7 cannot erase its hits (a hit needs no other dataset). It runs once a decision exists,
 *   and not at all when no L1/L2 dataset has a generation, no distrust dates are loaded and the policy has no condition,
 *   but for a path out of date with a source of the CT log list. It runs before step 7
 *   because every path the re-walk completes adds its leaf-issuer key, which step 7 queries; the decision it leaves
 *   (its reported path, keys and detail) is the evaluation's from then on.
 * - **Step 7:** [queryCrlite], once per distinct leaf-issuer key, or, on `NO_ISSUER`, per presented key.
 * - **The CT layer (spec §5.7):** [ctLayer] over the path then reported, in its own guard, with [verifier] for the logs'
 *   signatures and [memo] for those verified before. It needs a clock read.
 * - **Step 8:** [fire] over the facts gathered, then the exemptions for fired, exemptable `REJECT` rules, then the
 *   verdict ([verdict]). The exemptions' `PresentedChain` is built by [chainOf] (a test seam), and only once an
 *   exemption is about to run, since it hashes every SPKI and reads every SAN.
 * - **[keepAnswers]:** keeps step 7's answers on the result for [Evaluated.shadow], for a handshake with a shadow policy
 *   set; otherwise nothing is kept.
 *
 * The boundary catches every throwable but a fatal one ([isFatal]: every `VirtualMachineError` except
 * `StackOverflowError`, rethrown) and adds `ENGINE_ERROR` with a `Finding.EngineError(BOUNDARY)` to the rules fired so
 * far, `REVOKED` included, never replacing them. After a catch no exemption runs: those that completed before it stand,
 * and the rest are not exempt. A throwing exemption is not exempt and adds `ENGINE_ERROR` with a
 * `Finding.EngineError(EXEMPTION)`. A caught `InterruptedException` sets the thread's interrupt flag again ([absorb]).
 */
@OptIn(RevoktInternalApi::class)
@Suppress("LongParameterList") // The evaluation's inputs, then its seams.
internal fun evaluate(
    input: EvaluationInput,
    engineName: String,
    clock: () -> Long,
    decide: (nowMillis: Long) -> PathDecision,
    verifier: SignatureVerifier,
    timeSource: TimeSource = TimeSource.Monotonic,
    chainOf: (List<ByteArray>, List<ParsedCertificate?>) -> PresentedChain = PresentedChain::of,
    keepAnswers: Boolean = false,
    memo: SignatureMemo? = null,
): Evaluated {
    val start = timeSource.markNow()
    val acc = Accumulator(engineName)
    val now = guarded(acc) { clock() }
    val dataStates = dataStates(input.snapshot, input.policy, now, input.intermediates)
    val published = input.snapshot.crlite != null
    if (now != null) {
        guarded(acc) {
            val decision = decide(now)
            acc.decision = decision
            val status = decision.path.status
            check(decision.issuerKeys.isNotEmpty() || (status != PathStatus.FOUND && status != PathStatus.NOT_WALKED)) {
                "a $status decision with no leaf-issuer key: no keys is never a clean answer"
            }
        }
    }
    val walked = acc.decision
    // Made only when the CT layer judges, in its guard, and then the shadow's too.
    val signatures =
        lazy {
            val leaf = checkNotNull(walked?.parses?.first()) { "a reported path has a leaf that was read" }
            SctSignatures(verifier, leaf.der.toByteString().sha256(), memo)
        }
    if (walked != null && now != null) testPaths(walked, input, input.policy, acc, CtInputs(now, signatures))
    val verdict = decideOutcome(input, input.policy, now, dataStates, published, acc, start, chainOf)
    val decision = acc.decision
    // No answers to keep after the boundary caught a throw: then the shadow is skipped (spec §5.1 flow step 3a).
    val answered =
        if (keepAnswers && now != null && !acc.boundaryError) {
            decision?.let {
                Answered(
                    input,
                    now,
                    it,
                    walked ?: it,
                    acc.crlite,
                    acc.layer,
                    acc.ct,
                    signatures,
                    published,
                    engineName,
                    timeSource,
                    chainOf,
                )
            }
        } else {
            null
        }
    return Evaluated(verdict, decision, answered)
}

/** What the CT layer reads besides the evaluation's input: the clock read [now] and the [signatures] checked so far. */
private class CtInputs(
    val now: Long,
    val signatures: Lazy<SctSignatures>,
)

/**
 * Step 8's path rules under [policy] over [walked], the decision of steps 1 to 6, then step 7, into [acc]. Step 7 asks
 * about the keys of the decision the path rules left, every path the re-walk completed included, even when they
 * recorded the boundary's error: that error stands beside the answers. [known] are the answers this evaluation already has, null on the enforced run. The CT layer is last: it reads the path those rules chose.
 */
private fun testPaths(
    walked: PathDecision,
    input: EvaluationInput,
    policy: PolicyForm,
    acc: Accumulator,
    ct: CtInputs,
    known: List<Finding.Crlite>? = null,
) {
    acc.decision = walked
    guarded(acc) {
        // Each stage is published as it completes, so a later throw keeps the evidence already confirmed.
        layerPaths(walked, input.pathRules(policy)) {
            acc.decision = it.decision
            acc.judged = it.judged
            acc.layer = it.result
        }
        acc.layer.failure?.let { throw it }
    }
    guarded(acc) { queryCrlite(acc.decision ?: walked, input.snapshot, acc, known) }
    guarded(acc) { acc.ct = ctLayer(acc.judged ?: walked, input, ct.now, ct.signatures) }
}

/**
 * Decision step 8 under [policy] over what [acc] gathered: the rule table, the exemptions for its fired, exemptable
 * `REJECT` rules (inside the boundary, and only with a clock read and a decision and no throw caught yet), then the
 * verdict.
 */
@Suppress("LongParameterList") // Step 8's inputs, shared by the enforced evaluation and the shadow.
private fun decideOutcome(
    input: EvaluationInput,
    policy: PolicyForm,
    now: Long?,
    dataStates: Map<Dataset, Finding.DataState>,
    published: Boolean,
    acc: Accumulator,
    start: TimeMark,
    chainOf: (List<ByteArray>, List<ParsedCertificate?>) -> PresentedChain,
): Verdict {
    val decision = acc.decision
    val path = decision?.path ?: notWalked(input)
    val preloadKeys = input.preload?.set?.keys
    val hasCondition = policy.distrustCondition != null
    val hasDates = input.snapshot.dates != null
    val pre = fire(acc.facts(path.status, published, dataStates, preloadKeys, hasCondition, hasDates), policy)
    if (now != null && decision != null && !acc.boundaryError) {
        guarded(acc) { exempt(pre, input, policy, decision, now, dataStates, acc, chainOf) }
    }
    // An exemption that threw, or a throw the boundary caught while they ran, fires ENGINE_ERROR, which is not
    // exemptable, so one more pass over the table is the whole of it.
    val facts = acc.facts(path.status, published, dataStates, preloadKeys, hasCondition, hasDates)
    return verdict(
        Outcomes(fire(facts, policy), acc.exempted),
        path,
        facts,
        acc,
        input.snapshot.generationEpoch,
        start,
    )
}

/** Step 8's result: the [fired] rules with their outcomes and the [exempted] ones among them. */
private class Outcomes(
    val fired: List<FiredRule>,
    val exempted: Set<Rule>,
)

/**
 * Decision step 7 (spec §5.1, §4 "Status-to-rule mappings"): one `CrliteQuery(issuerSpkiHash, the leaf's rawSerial, the
 * leaf's SCTs)` per distinct leaf-issuer key, in `issuerSpkiSha256s` order, each asked of the one generation [snapshot]
 * holds, whatever is published meanwhile, and a `Finding.Crlite` per key. With no CRLite generation in the snapshot
 * nothing is asked: the finding is synthesised as `NO_DATA`, which fires nothing. With no key, or on an MTC path (spec
 * §5.1 step 3), nothing is queried, but [queryPresented] on `NO_ISSUER`. A key among [known], the answers of the
 * evaluation a shadow re-runs, keeps that answer.
 */
@OptIn(RevoktInternalApi::class)
private fun queryCrlite(
    decision: PathDecision,
    snapshot: GenerationSnapshot,
    acc: Accumulator,
    known: List<Finding.Crlite>?,
) {
    if (decision.path.status == PathStatus.NO_ISSUER) {
        // No policy changes what was presented, so a shadow's answers are the evaluation's.
        if (known != null) acc.crlite += known else queryPresented(decision, snapshot, acc)
        return
    }
    // On an MTC path no published filter answers for the leaf, so MTC_UNCHECKED fires in place of an answer.
    if (decision.issuerKeys.isEmpty() || decision.mtc) return
    val serial = requireNotNull(decision.serial) { "a decision with leaf-issuer keys carries the leaf's serial" }
    val generation = snapshot.crlite
    for (key in decision.issuerKeys) {
        val asked = known?.firstOrNull { it.issuerSpkiSha256?.toByteString() == key }
        if (asked != null) {
            acc.crlite += asked
            continue
        }
        val result = generation?.query(key, serial, decision.scts) ?: CrliteQueryResult.NO_DATA
        acc.crlite += crliteFinding(result, key, generation)
    }
}

/**
 * Step 7 on `NO_ISSUER` (spec §5.1 step 7 "With no path"): no path names the leaf's issuer, so the leaf is asked about
 * under each other presented key, and `REVOKED` under one that signed it is the only answer kept. The filter is asked
 * first and a signature verified only after a `REVOKED`. Each confirmed hit is in [acc] before the next key is asked, so
 * a query that throws leaves it standing.
 */
private fun queryPresented(
    decision: PathDecision,
    snapshot: GenerationSnapshot,
    acc: Accumulator,
) {
    val generation = snapshot.crlite ?: return
    val serial = decision.serial ?: return
    decision.unpathed
        ?.leafIssuers { generation.query(it, serial, decision.scts) == CrliteQueryResult.REVOKED }
        ?.forEach { acc.crlite += crliteFinding(CrliteQueryResult.REVOKED, it, generation) }
}

@OptIn(RevoktInternalApi::class)
private fun CrliteHandle.query(
    key: ByteString,
    serial: ByteArray,
    scts: List<CrliteSct>,
): CrliteQueryResult =
    prepared.query(
        CrliteQuery
            .Builder()
            .issuerSpkiHash(key.toByteArray())
            .serial(serial)
            .scts(scts)
            .build(),
    )

@OptIn(RevoktInternalApi::class)
private fun crliteFinding(
    result: CrliteQueryResult,
    key: ByteString,
    generation: CrliteHandle?,
): Finding.Crlite =
    Finding.Crlite
        .Builder()
        .result(result)
        .issuerSpkiSha256(key.toByteArray())
        .coverageEndMillis(generation?.coverageEndMillis)
        .build()

/**
 * The path an exemption of [rule] sees: [PathDecision.path], without its anchor when that path is not in date, whatever the
 * rule (onecrl.md §4 "Exemptions"). The platform's path is then another one, perhaps under another anchor, so a server could
 * otherwise choose the anchor with an expired certificate. The rules of the distrust dates do not see it either on a path the
 * platform did not accept or whose root was not placed ([PathLayerResult.rootKnown], spec §4.2).
 */
private fun PathDecision.pathFor(
    rule: Rule,
    layer: PathLayerResult,
): Finding.Path {
    val dates = rule == Rule.DISTRUST_AFTER || rule == Rule.DISTRUST_AFTER_UNCHECKED
    val seen = inDate && (layer.rootKnown || !dates)
    return if (seen) path else path.newBuilder().anchorCertSha256(null).build()
}

/**
 * Step 8's exemptions (spec §4 `Exemption`, §8): one call per fired, exemptable `REJECT` rule with an exemption
 * registered in [policy], in `Rule.PRECEDENCE` order. The `PresentedChain` is built only once one is about to run, from the
 * decision's own parses so nothing is parsed twice.
 */
@Suppress("LongParameterList") // The exemption context's inputs.
private fun exempt(
    pre: List<FiredRule>,
    input: EvaluationInput,
    policy: PolicyForm,
    decision: PathDecision,
    now: Long,
    dataStates: Map<Dataset, Finding.DataState>,
    acc: Accumulator,
    chainOf: (List<ByteArray>, List<ParsedCertificate?>) -> PresentedChain,
) {
    val running =
        pre
            .filter { it.outcome == Outcome.REJECT && it.rule.exemptable }
            .mapNotNull { fired -> policy.exemption(fired.rule)?.let { fired.rule to it } }
    var chain: PresentedChain? = null
    for ((rule, exemption) in running) {
        val presented =
            chain ?: run {
                val parses = decision.parses.toList()
                chainOf(input.presented, parses)
            }.also { chain = it }
        val context =
            ExemptionContext
                .Builder()
                .rule(rule)
                .chain(presented)
                .path(decision.pathFor(rule, acc.layer))
                .primedHost(input.host)
                .nowMillis(now)
                .dataStates(dataStates)
                .rootPlaced { decision.placed() }
                .build()
        @Suppress("TooGenericExceptionCaught") // §4: a throw of any kind but a fatal one is not exempt
        try {
            if (exemption.isExempt(context)) acc.exempted += rule
        } catch (t: Throwable) {
            absorb(t)
            acc.exemptionErrors += "the exemption for $rule threw ${described(t)}"
        }
    }
}

/**
 * The verdict (spec §4 `Verdict`, §5.1 decision step 8): the fired rules of [outcomes] are its `firedRules`, exempted ones
 * included; its `rejectingRule` is the first fired, non-exempted `REJECT` rule in `Rule.PRECEDENCE` ([rejectingRule]), and it is
 * `Rejected` exactly when there is one; `crlite` is the first `REVOKED` finding in `issuerSpkiSha256s` order, else the
 * one for the first key, else null.
 *
 * `findings` lists the path, the decision's findings with what asking for the root added ([PathDecision.rootError]), the `Crlite` findings in key order, the L1/L2 layer's `PathHit`s
 * in their order (onecrl.md §4 "Hits"), its `DistrustedCertificate`s in theirs (§4.1), the CT layer's (§5.7), the data states in `Dataset`
 * order, the engine errors (the engine's, the boundary's, the exemptions', each in the order they occurred) and one
 * `Exempted` per exempted rule, in `Rule.PRECEDENCE` order.
 */
@OptIn(RevoktInternalApi::class)
private fun verdict(
    outcomes: Outcomes,
    path: Finding.Path,
    facts: RuleFacts,
    acc: Accumulator,
    epoch: Long,
    start: TimeMark,
): Verdict {
    val rules = outcomes.fired.mapTo(HashSet()) { it.rule }
    val rule = rejectingRule(outcomes.fired, outcomes.exempted)
    val crlite = acc.crlite.firstOrNull { it.result == CrliteQueryResult.REVOKED } ?: acc.crlite.firstOrNull()
    val findings =
        buildList {
            add(path)
            acc.decision?.let { addAll(it.allFindings()) }
            addAll(acc.crlite)
            addAll(acc.layer.hits)
            addAll(acc.layer.distrusted)
            addAll(acc.ct?.findings.orEmpty())
            addAll(facts.dataStates.values)
            addAll(acc.engineErrors(Rule.ENGINE_ERROR in facts.crliteRules, facts.crlitePublished))
            Rule.PRECEDENCE.filter { it in outcomes.exempted }.forEach {
                add(
                    Finding.Exempted
                        .Builder()
                        .rule(it)
                        .build(),
                )
            }
        }
    val elapsedNanos = start.elapsedNow().inWholeNanoseconds
    return if (rule == null) {
        Verdict.Accepted
            .Builder()
            .firedRules(rules)
            .findings(findings)
            .elapsedNanos(elapsedNanos)
            .path(path)
            .crlite(crlite)
            .dataStates(facts.dataStates)
            .generationEpoch(epoch)
            .build()
    } else {
        Verdict.Rejected
            .Builder()
            .firedRules(rules)
            .rejectingRule(rule)
            .findings(findings)
            .elapsedNanos(elapsedNanos)
            .path(path)
            .crlite(crlite)
            .dataStates(facts.dataStates)
            .generationEpoch(epoch)
            .build()
    }
}

/** The path of an evaluation that never reached the walk (spec §5.5): `NOT_WALKED`, nothing else known. */
private fun notWalked(input: EvaluationInput): Finding.Path =
    Finding.Path
        .Builder()
        .status(PathStatus.NOT_WALKED)
        .source(input.source)
        .build()

/**
 * Runs [block] inside the catch boundary (spec §5.5): a fatal throwable is rethrown, any other is recorded on [acc] as
 * the boundary's error and the result is null.
 */
@Suppress("TooGenericExceptionCaught") // §5.5: the boundary catches Throwable
private inline fun <T> guarded(
    acc: Accumulator,
    block: () -> T,
): T? =
    try {
        block()
    } catch (t: Throwable) {
        absorb(t)
        acc.boundaryErrors += "caught ${described(t)}"
        null
    }

/** [t] as a message; a throwable whose own `toString` throws is named by its class. */
@Suppress("TooGenericExceptionCaught") // a consumer throwable's toString is consumer code
private fun described(t: Throwable): String =
    try {
        t.toString()
    } catch (e: Throwable) {
        absorb(e)
        t::class.simpleName ?: "a throwable"
    }

/**
 * What one evaluation has gathered so far, kept whole when the boundary catches a throw: the decision, the `Crlite`
 * findings of the keys answered, the L1/L2 [layer] (including hits from an incomplete check, kept alongside
 * `ENGINE_ERROR`), the CT layer's answer [ct], the boundary's error messages, and the
 * rules exempted and the exemptions' errors. [engineName] names the engine's errors.
 */
private class Accumulator(
    private val engineName: String,
) {
    var decision: PathDecision? = null

    /** The decision whose path CT judges ([Layered.judged]). */
    var judged: PathDecision? = null
    val crlite = ArrayList<Finding.Crlite>()
    var layer: PathLayerResult = PathLayerResult.NONE
    var ct: CtResult? = null
    val boundaryErrors = ArrayList<String>()
    val exempted = HashSet<Rule>()
    val exemptionErrors = ArrayList<String>()

    val boundaryError: Boolean get() = boundaryErrors.isNotEmpty()

    fun facts(
        status: PathStatus,
        published: Boolean,
        dataStates: Map<Dataset, Finding.DataState>,
        preloadKeys: Set<ByteString>?,
        hasCondition: Boolean,
        hasDates: Boolean,
    ): RuleFacts =
        RuleFacts(
            pathStatus = status,
            crliteResults = crlite.map { it.result },
            crlitePublished = published,
            dataStates = dataStates,
            boundaryError = boundaryError,
            exemptionError = exemptionErrors.isNotEmpty(),
            pathRules = layer.rules,
            crliteKeys = crlite.map { it.issuerSpkiSha256?.toByteString() },
            preloadKeys = preloadKeys,
            mtc = decision?.mtc == true,
            // Set until a full test clears it, so a missing path or a throw leaves it set.
            conditionUnchecked = hasCondition && !layer.conditionTested,
            // The same, but a missing path has a rule of its own.
            distrustAfterUnchecked = hasDates && !layer.distrustTested && decision?.detail?.terminalKind != null,
            ctRule = ct?.rule,
        )

    /**
     * One `EngineError` per producer occurrence (spec §5.5): one per key whose answer is the engine's error, but only
     * when [engineFired] (key aggregation fired the engine's `ENGINE_ERROR`; on `Budget` or beside a `REVOKED` key it
     * is a `Crlite` finding only), then the boundary's, then the exemptions'.
     */
    fun engineErrors(
        engineFired: Boolean,
        published: Boolean,
    ): List<Finding.EngineError> =
        buildList {
            if (engineFired) {
                for (c in crlite) {
                    val message =
                        when {
                            c.result == CrliteQueryResult.ENGINE_ERROR -> {
                                "the engine answered ENGINE_ERROR"
                            }

                            c.result == CrliteQueryResult.NO_DATA && published -> {
                                "the engine answered NO_DATA while a generation is published"
                            }

                            else -> {
                                continue
                            }
                        }
                    add(error(message, EngineErrorProducer.ENGINE, engineName))
                }
            }
            boundaryErrors.forEach { add(error(it, EngineErrorProducer.BOUNDARY, null)) }
            exemptionErrors.forEach { add(error(it, EngineErrorProducer.EXEMPTION, null)) }
        }

    private fun error(
        message: String,
        producer: EngineErrorProducer,
        engineName: String?,
    ): Finding.EngineError =
        Finding.EngineError
            .Builder()
            .message(message)
            .producer(producer)
            .engineName(engineName)
            .build()
}
