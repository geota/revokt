// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EngineErrorProducer
import dev.revokt.ExemptionContext
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.PresentedChain
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.walker.ByteChain
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.isFatal
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * A [RevocationEngine] with its [name] read once (spec §3.2: "revokt reads it once per instance"): the `engineName` of
 * every `ENGINE_ERROR` whose producer is the engine, however many queries run.
 */
@OptIn(RevoktInternalApi::class)
internal class NamedEngine(
    val engine: RevocationEngine,
) {
    val name: String = engine.name
}

/**
 * One evaluation's inputs besides the engine and the decision (spec §5.1 flow step 2): the [certificates] presented,
 * leaf first; [host] as host' (already normalised, so it is never normalised twice); the [snapshot] and [policy] read
 * once for this handshake; and the chain's [source], which a path the evaluation never reached reports.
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
) {
    constructor(
        presented: List<ByteArray>,
        host: String?,
        snapshot: GenerationSnapshot,
        policy: PolicyForm,
        source: ChainSource = ChainSource.RECONSTRUCTED,
    ) : this(ByteChain(presented), host, snapshot, policy, source)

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
     * and the same clock read. [policy]'s own `requiredDatasets`, staleness map, outcomes and exemptions apply, so its
     * data rules are its own. It runs under its own boundary, which covers all of it: a throwing shadow exemption is
     * not exempt and adds a shadow-only `EngineError(EXEMPTION)`; any other throw short of a fatal error (§5.5) adds an
     * `EngineError(BOUNDARY)`, inside step 8 to the rules fired so far, elsewhere to a verdict of `ENGINE_ERROR` alone
     * ([caught]); none of it touches [verdict]. Null, with nothing run, when [verdict] carries `EngineError(BOUNDARY)`
     * or the evaluation kept no answers.
     */
    fun shadow(policy: PolicyForm): Verdict? {
        val a = answered ?: return null
        // §5.5: the shadow's boundary catches Throwable, as the enforced one does.
        @Suppress("TooGenericExceptionCaught")
        return try {
            val start = a.timeSource.markNow()
            val acc = Accumulator(a.engineName)
            acc.decision = a.decision
            acc.crlite += a.crlite
            acc.layer = a.layer
            val dataStates = dataStates(a.input.snapshot, policy, a.now)
            decideOutcome(a.input, policy, a.now, dataStates, a.published, acc, start, a.chainOf)
        } catch (t: Throwable) {
            absorb(t)
            caught(a, policy, t)
        }
    }

    /**
     * The shadow verdict of a throw outside step 8's own catch: `ENGINE_ERROR` alone, at [policy]'s outcome, with the
     * path, the CRLite findings and one `EngineError(BOUNDARY)`; no data states, since computing them may be what threw.
     */
    @OptIn(RevoktInternalApi::class)
    private fun caught(
        a: Answered,
        policy: PolicyForm,
        t: Throwable,
    ): Verdict {
        val path = a.decision.path
        val error =
            Finding.EngineError
                .Builder()
                .message("caught ${described(t)}")
                .producer(EngineErrorProducer.BOUNDARY)
                .build()
        val crlite = a.crlite.firstOrNull { it.result == CrliteQueryResult.REVOKED } ?: a.crlite.firstOrNull()
        val rules = setOf(Rule.ENGINE_ERROR)
        val findings = listOf(path) + a.decision.findings + a.crlite + a.layer.hits + error
        val epoch = a.input.snapshot.generationEpoch
        return if (policy.outcome(Rule.ENGINE_ERROR) == Outcome.REJECT) {
            Verdict.Rejected
                .Builder()
                .rules(rules)
                .rule(Rule.ENGINE_ERROR)
                .findings(findings)
                .path(path)
                .crlite(crlite)
                .generationEpoch(epoch)
                .build()
        } else {
            Verdict.Accepted
                .Builder()
                .rules(rules)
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
 * [decision], its CRLite findings in key order ([crlite]), the L1/L2 [layer] (whose hits and aggregation never read the
 * policy, onecrl.md §4) and whether a generation was [published]; with the engine's name and the seams step 8 needs.
 */
internal class Answered(
    val input: EvaluationInput,
    val now: Long,
    val decision: PathDecision,
    val crlite: List<Finding.Crlite>,
    val layer: PathLayerResult,
    val published: Boolean,
    val engineName: String,
    val timeSource: TimeSource,
    val chainOf: (List<ByteArray>, List<ParsedCertificate?>) -> PresentedChain,
)

/**
 * Decision steps 1 to 8 inside spec §5.5's one catch boundary.
 *
 * - **Data rules, before the boundary:** one guarded read of [clock] (a throw is `ENGINE_ERROR(BOUNDARY)`, never an
 *   escape), then [dataStates] from the snapshot, merged into every verdict whatever happens next.
 * - **Steps 1 to 6:** [decide], given the clock read. A throw reports the path `NOT_WALKED`. A decision with no
 *   leaf-issuer key whose status fires no rule of its own (`FOUND`, `NOT_WALKED`) is the boundary's error, so no keys
 *   is never read as a clean answer.
 * - **Step 7:** [queryCrlite], once per distinct leaf-issuer key.
 * - **Step 8's L1/L2 layer:** [pathLayer] over the decision's found paths ([foundPaths], read back through [index], the
 *   candidate index the decision read), with the snapshot's L1/L2 evidence, under its own guard so a throw in step 7
 *   leaves it to run (onecrl.md §4: a hit needs no other dataset). It runs once a decision exists, and not at all
 *   when no L1/L2 dataset has a generation.
 * - **Step 8:** [fire] over the facts gathered, then the exemptions for fired, exemptable `REJECT` rules, then the
 *   verdict ([verdict]). The exemptions' `PresentedChain` is built by [chainOf] (a test seam), and only once an
 *   exemption is about to run, since it hashes every SPKI and reads every SAN.
 * - **[keepAnswers]:** keeps step 7's answers on the result for [Evaluated.shadow], for a handshake with a shadow policy
 *   set; otherwise nothing is kept.
 * - **[decided]:** given the decision once [decide] returned and it passed the keys check, inside the boundary and
 *   before step 7: the trust manager's path-cache put (spec §5.1 flow step 2), so a decision that threw, or failed the
 *   check, is never cached.
 *
 * The boundary catches every throwable but a fatal one ([isFatal]: every `VirtualMachineError` except
 * `StackOverflowError`, rethrown) and adds `ENGINE_ERROR` with a `Finding.EngineError(BOUNDARY)` to the rules fired so
 * far, `REVOKED` included, never replacing them. After a catch no exemption runs: those that completed before it stand,
 * and the rest are not exempt. A throwing exemption is not exempt and adds `ENGINE_ERROR` with a
 * `Finding.EngineError(EXEMPTION)`. A caught `InterruptedException` sets the thread's interrupt flag again ([absorb]).
 */
@OptIn(RevoktInternalApi::class)
@Suppress("LongParameterList") // The evaluation's inputs, then its seams and the trust manager's path-cache hook.
internal fun evaluate(
    input: EvaluationInput,
    engine: NamedEngine,
    clock: () -> Long,
    decide: (nowMillis: Long) -> PathDecision,
    index: CandidateIndex,
    timeSource: TimeSource = TimeSource.Monotonic,
    chainOf: (List<ByteArray>, List<ParsedCertificate?>) -> PresentedChain = PresentedChain::of,
    keepAnswers: Boolean = false,
    decided: (PathDecision) -> Unit = {},
): Evaluated {
    val start = timeSource.markNow()
    val acc = Accumulator(engine.name)
    val now = guarded(acc) { clock() }
    val dataStates = dataStates(input.snapshot, input.policy, now)
    val published = input.snapshot.datasets[Dataset.CRLITE]?.generationId != null
    if (now != null) {
        guarded(acc) {
            val decision = decide(now)
            acc.decision = decision
            val status = decision.path.status
            check(decision.issuerKeys.isNotEmpty() || (status != PathStatus.FOUND && status != PathStatus.NOT_WALKED)) {
                "a $status decision with no leaf-issuer key: no keys is never a clean answer"
            }
            decided(decision)
            queryCrlite(decision, input.snapshot, published, engine.engine, acc)
        }
        acc.decision?.let { decision ->
            guarded(acc) {
                acc.layer = layer(decision, input, index)
                acc.layer.failure?.let { throw it }
            }
        }
    }
    val verdict = decideOutcome(input, input.policy, now, dataStates, published, acc, start, chainOf)
    val decision = acc.decision
    // No answers to keep after the boundary caught a throw: then the shadow is skipped (spec §5.1 flow step 3a).
    val answered =
        if (keepAnswers && now != null && !acc.boundaryError) {
            decision?.let {
                Answered(input, now, it, acc.crlite, acc.layer, published, engine.name, timeSource, chainOf)
            }
        } else {
            null
        }
    return Evaluated(verdict, decision, answered)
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
    val pre = fire(acc.facts(path.status, published, dataStates), policy)
    if (now != null && decision != null && !acc.boundaryError) {
        guarded(acc) { exempt(pre, input, policy, decision, now, dataStates, acc, chainOf) }
    }
    // An exemption that threw, or a throw the boundary caught while they ran, fires ENGINE_ERROR, which is not
    // exemptable, so one more pass over the table is the whole of it.
    val facts = acc.facts(path.status, published, dataStates)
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
 * Decision step 7 (spec §5.1, §4 "Status-to-rule mappings"): one `CrliteQuery(issuerSpkiHash, the leaf's rawSerial,
 * the leaf's SCTs)` per distinct leaf-issuer key, in `issuerSpkiSha256s` order, through the injected engine, and a
 * `Finding.Crlite` per key. With no CRLite generation in the snapshot the engine is never asked: the finding is
 * synthesised as `NO_DATA`, which fires nothing. With no key nothing is queried.
 */
@OptIn(RevoktInternalApi::class)
private fun queryCrlite(
    decision: PathDecision,
    snapshot: GenerationSnapshot,
    published: Boolean,
    engine: RevocationEngine,
    acc: Accumulator,
) {
    if (decision.issuerKeys.isEmpty()) return
    val serial = requireNotNull(decision.serial) { "a decision with leaf-issuer keys carries the leaf's serial" }
    for (key in decision.issuerKeys) {
        val result =
            if (published) {
                engine.query(
                    CrliteQuery
                        .Builder()
                        .issuerSpkiHash(key.toByteArray())
                        .serial(serial)
                        .scts(decision.scts)
                        .build(),
                )
            } else {
                CrliteQueryResult.NO_DATA
            }
        acc.crlite +=
            Finding.Crlite
                .Builder()
                .result(result)
                .issuerSpkiSha256(key.toByteArray())
                .coverageEndMillis(if (published) snapshot.coverageEndMillis else null)
                .build()
    }
}

/**
 * Step 8's L1/L2 layer for [decision] (onecrl.md §4): nothing when the snapshot holds no L1/L2 generation, so no path
 * is read back; otherwise [pathLayer] over its found paths.
 */
private fun layer(
    decision: PathDecision,
    input: EvaluationInput,
    index: CandidateIndex,
): PathLayerResult {
    val evidence = input.snapshot.pathEvidence
    if (evidence.isEmpty()) return PathLayerResult.NONE
    return pathLayer(foundPaths(decision, input.certificates, index), evidence)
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
                // The parses first: a path-cache hit reads them from the live chain now, so the bytes are those read.
                val parses = decision.parses.toList()
                chainOf(input.presented, parses)
            }.also { chain = it }
        val context =
            ExemptionContext
                .Builder()
                .rule(rule)
                .chain(presented)
                .path(decision.path)
                .primedHost(input.host)
                .nowMillis(now)
                .dataStates(dataStates)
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
 * The verdict (spec §4 `Verdict`, §5.1 decision step 8): the fired rules of [outcomes] are its `rules`, exempted ones
 * included; its `rule` is the first fired, non-exempted `REJECT` rule in `Rule.PRECEDENCE` ([verdictRule]), and it is
 * `Rejected` exactly when there is one; `crlite` is the first `REVOKED` finding in `issuerSpkiSha256s` order, else the
 * one for the first key, else null.
 *
 * `findings` lists the path, the decision's findings, the `Crlite` findings in key order, the L1/L2 layer's `PathHit`s in
 * their order (onecrl.md §4 "Hits"), the data states in `Dataset` order, the engine errors (the engine's, the
 * boundary's, the exemptions', each in the order they occurred) and one `Exempted` per exempted rule, in
 * `Rule.PRECEDENCE` order.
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
    val rule = verdictRule(outcomes.fired, outcomes.exempted)
    val crlite = acc.crlite.firstOrNull { it.result == CrliteQueryResult.REVOKED } ?: acc.crlite.firstOrNull()
    val findings =
        buildList {
            add(path)
            acc.decision?.let { addAll(it.findings) }
            addAll(acc.crlite)
            addAll(acc.layer.hits)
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
            .rules(rules)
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
            .rules(rules)
            .rule(rule)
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
 * `ENGINE_ERROR`), the boundary's error messages, and the
 * rules exempted and the exemptions' errors. [engineName] names the engine's errors.
 */
private class Accumulator(
    private val engineName: String,
) {
    var decision: PathDecision? = null
    val crlite = ArrayList<Finding.Crlite>()
    var layer: PathLayerResult = PathLayerResult.NONE
    val boundaryErrors = ArrayList<String>()
    val exempted = HashSet<Rule>()
    val exemptionErrors = ArrayList<String>()

    val boundaryError: Boolean get() = boundaryErrors.isNotEmpty()

    fun facts(
        status: PathStatus,
        published: Boolean,
        dataStates: Map<Dataset, Finding.DataState>,
    ): RuleFacts =
        RuleFacts(
            pathStatus = status,
            crliteResults = crlite.map { it.result },
            crlitePublished = published,
            dataStates = dataStates,
            boundaryError = boundaryError,
            exemptionError = exemptionErrors.isNotEmpty(),
            pathRules = layer.rules,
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
