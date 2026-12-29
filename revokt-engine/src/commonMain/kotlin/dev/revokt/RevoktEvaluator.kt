// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt

import dev.revokt.engine.evaluate.Evaluated
import dev.revokt.engine.evaluate.EvaluationInput
import dev.revokt.engine.evaluate.evaluate
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.DecideInputs
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.decideVerified
import dev.revokt.engine.walker.verifiedAnchorSnapshotId

/**
 * The single [Evaluator] (spec §4 `revokt.evaluator`, §11's 0.2 row): decision steps 1 to 8 over one candidate index,
 * outside any trust manager, so with no step 1 to fall back to, no step 4 and no `PLATFORM_ONLY` promotion (the
 * walker's reason is reported directly). [evaluate] emits no event and counts nothing (§4, B32).
 *
 * - **Before any boundary** (§4, §5.5): [lifecycle] outside `STARTED`, and [anchors] with no index yet (a start over an
 *   empty or throwing default trust store), throw `IllegalStateException`.
 * - **One read each at entry** (§5.1 decision step 1, flow step 2): [anchors], [generation] and [policy], threaded
 *   through the whole evaluation; the preload set the index holds is that read's (§7.4), for the walk, decision step
 *   8's `NOT_ENROLLED` split and `Verdict.dataStates[INTERMEDIATES]`.
 * - **`presented`** is decided over that index ([decide]: steps 2, 3, 5 and 6 with [walk]'s verifier, probe, shared
 *   cross-call memo and PKIX fallback, null under `pkixFallback(false)`), `anchorSnapshotId` being the snapshot's id.
 * - **`verifiedPath`** is trusted without re-verification ([decideVerified]): no walk, `source = PLATFORM`, and the
 *   path is both the reported path and the exemptions' chain. A one-certificate path consults the snapshot (step
 *   2's anchor-by-bytes test), and a longer one does where something asks about its root: a condition, the distrust
 *   dates or a source of `CT_LOGS`. `anchorSnapshotId` is the snapshot's id there, and 0 otherwise. When a request carries
 *   both, the verified path wins and the walk is skipped, as on the trust-manager flow where a platform-verified chain
 *   (step 4) makes the walk unnecessary; `EvaluationRequest` has already checked that it starts with the presented
 *   leaf (the maintainer's decision on #195).
 * - **The time** is the request's `nowMillis`, else one read of [clock]; the host is host' (§5.1 flow step 2).
 * - **One `DEBUG` line per evaluation** to [logger]: the path's status and reason, then the decision's [PathDetail]
 *   (the walker's reason and counters, the reported path, `anchorSnapshotId`), or "no decision" with the
 *   `anchorSnapshotId` when the boundary caught a throw before one.
 *
 * [handshake] is the trust managers' entry over the same engine, walk inputs (the cross-call memo is one per `Revokt`,
 * §5.1 limits) and suppliers.
 */
@OptIn(RevoktInternalApi::class)
internal class RevoktEvaluator(
    private val lifecycle: () -> RevoktLifecycle,
    private val anchors: () -> IndexedSnapshot?,
    private val generation: () -> GenerationSnapshot,
    private val policy: () -> PolicyForm,
    engine: RevocationEngine,
    private val walk: DecideInputs,
    private val clock: () -> Long,
    private val logger: RevoktLogger = RevoktLogger { _, _, _ -> },
    private val deciders: Deciders = Deciders(),
) : Evaluator {
    /** Read once per instance (spec §3.2): the `engineName` of every `ENGINE_ERROR` whose producer is the engine. */
    private val engineName: String = engine.name

    override fun evaluate(request: EvaluationRequest): Verdict {
        val state = lifecycle()
        check(state == RevoktLifecycle.STARTED) { "Evaluator.evaluate needs a STARTED Revokt; it is $state" }
        val indexed = checkNotNull(anchors()) { "Evaluator.evaluate has no candidate index: no anchor snapshot exists" }
        val verified = request.verifiedPath?.map { it.toByteArray() }
        val chain =
            checkNotNull(verified ?: request.presented?.map { it.toByteArray() }) {
                "a request holds a chain or a path (spec §4)"
            }
        val input =
            EvaluationInput(
                chain,
                normalisedHost(request.host),
                generation(),
                policy(),
                source = request.chainSource,
                preload = indexed.preload,
                origins = indexed.shipped,
                tlsScts = request.tlsScts,
            )
        return run(Route.EVALUATOR, input, indexed, verified = verified != null, nowMillis = request.nowMillis).verdict
    }

    /**
     * A trust manager's flow steps 2 and 3 (spec §5.1) once flow step 1 accepted the chain: decision steps 1 to 8 over
     * [indexed], the trust manager's one anchor-snapshot read, with step 6's `PLATFORM_ONLY` promotion, since the
     * platform accepted the chain. [certificates] are the presented chain (leaf first), which `decide` reads inside the
     * catch boundary (spec §5.5, §5.3): a throw reading the leaf is the verdict's `ENGINE_ERROR`, one reading an issuer
     * drops that candidate, and neither escapes. [host] is the host as the overload found it, normalised here, once, to
     * host'. The generation is read once, as in [evaluate], the policy is [form], the caller's one read of its policy
     * pair (by default one read of the policy supplier), and the time is one read of the clock. No lifecycle check: the
     * trust manager read the lifecycle before flow step 2. Counts nothing and emits nothing: that is the caller's
     * (B32), which reads the decision's detail for the counters that `Verdict` does not carry. With [shadow] the result
     * keeps step 7's answers for the caller's shadow policy (`Evaluated.shadow`). [snapshot] is the caller's one
     * generation read. [platform] is the platform's calls (Android): decision step 4's and the question about another
     * path.
     */
    @Suppress("LongParameterList") // One read of each handshake input.
    fun handshake(
        certificates: PresentedCertificates,
        host: String?,
        indexed: IndexedSnapshot,
        form: PolicyForm = policy(),
        shadow: Boolean = false,
        snapshot: GenerationSnapshot = generation(),
        platform: PlatformPaths? = null,
    ): Evaluated {
        val hostPrime = normalisedHost(host)
        val input =
            EvaluationInput(
                certificates,
                hostPrime,
                snapshot,
                form,
                preload = indexed.preload,
                origins = indexed.shipped,
            )
        return run(
            Route.TRUST_MANAGER,
            input,
            indexed,
            verified = false,
            nowMillis = null,
            keepAnswers = shadow,
            stepFour = platform?.let { StepFour(hostPrime, it) },
        )
    }

    /**
     * Decision steps 1 to 8 inside the one catch boundary, then the one `DEBUG` line, which names the [route]. The chain
     * is read inside decide.
     */
    @Suppress("LongParameterList") // One evaluation's inputs, decision step 4's call.
    private fun run(
        route: Route,
        input: EvaluationInput,
        indexed: IndexedSnapshot,
        verified: Boolean,
        nowMillis: Long?,
        keepAnswers: Boolean = false,
        stepFour: StepFour? = null,
    ): Evaluated {
        val snapshot = input.snapshot
        val asksRoot =
            input.policy.distrustCondition != null || snapshot.dates != null || Dataset.CT_LOGS in snapshot.datasets
        val evaluated =
            evaluate(
                input,
                engineName,
                clock = if (nowMillis != null) ({ nowMillis }) else clock,
                decide = { now ->
                    if (verified) {
                        deciders.verified(input.presented, indexed.index, indexed.snapshot, asksRoot, walk.verifier)
                    } else {
                        deciders.presented(
                            input.certificates,
                            indexed.index,
                            indexed.snapshot,
                            walk.at(now, platformOnly = route.platformOnly, stepFour = stepFour),
                        )
                    }
                },
                verifier = walk.verifier,
                keepAnswers = keepAnswers,
                memo = walk.crossCallMemo,
            )
        val verdict = evaluated.verdict
        val detail =
            evaluated.decision?.detail?.toString()
                ?: "no decision, anchorSnapshotId=${
                    if (verified) {
                        verifiedAnchorSnapshotId(input.presented, indexed.snapshot, asksRoot)
                    } else {
                        indexed.snapshot.id
                    }
                }"
        val reason = verdict.path.reason?.let { "($it)" } ?: ""
        logger.safeLog(LogLevel.DEBUG, "${route.label}: ${verdict.path.status}$reason: $detail")
        return evaluated
    }

    /**
     * Who asked: `Evaluator.evaluate`, which has no step 1, or a trust manager, whose step 1 accepted the chain, so its
     * walk `NotFound` is `NO_ISSUER(PLATFORM_ONLY)` (§5.1 decision step 6).
     */
    private enum class Route(
        val label: String,
        val platformOnly: Boolean,
    ) {
        EVALUATOR("evaluate", false),
        TRUST_MANAGER("handshake", true),
    }
}

/** [RevoktEvaluator]'s two decision routes: [decide] for a presented chain, [decideVerified] for a verified path. */
internal class Deciders(
    val presented: (PresentedCertificates, CandidateIndex, AnchorSnapshot, DecideContext) -> PathDecision = ::decide,
    val verified: (List<ByteArray>, CandidateIndex, AnchorSnapshot, Boolean, SignatureVerifier) -> PathDecision =
        ::decideVerified,
)
