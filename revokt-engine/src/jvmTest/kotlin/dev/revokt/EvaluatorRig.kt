// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt

import dev.revokt.engine.evaluate.NOW
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.servedBy
import dev.revokt.engine.evaluate.snapshot
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.runtime.Handshakes
import dev.revokt.engine.runtime.Listeners
import dev.revokt.engine.runtime.PolicyPair
import dev.revokt.engine.runtime.StatusCounters
import dev.revokt.engine.walker.AnchorOrigins
import dev.revokt.engine.walker.ByteChain
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.DecideInputs
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.decideVerified
import dev.revokt.engine.walker.lruMap
import dev.revokt.testing.SymVerifier
import java.util.IdentityHashMap

/**
 * A [RevoktEvaluator] over one walker fixture's world, its suppliers faked as `Revokt` (#143) will publish them: the
 * fields are what the next evaluation reads, and each supplier counts its reads. The verifier is the fixture's
 * [SymVerifier], counted in [verifications] and wrapped by `verifier`.
 */
@OptIn(RevoktTestingApi::class)
internal class EvaluatorRig(
    f: WalkerFixture,
    var policy: RevoktPolicy = RevoktPolicy.DEFAULT,
    generation: GenerationSnapshot = snapshot(),
    private val engine: RevocationEngine = StubEngine.always(CrliteQueryResult.NOT_REVOKED),
    fallback: PathBuilderFallback? = null,
    clock: () -> Long = { NOW },
    verifier: (SignatureVerifier) -> SignatureVerifier = { it },
    decidePresented: (PresentedCertificates, CandidateIndex, AnchorSnapshot, DecideContext) -> PathDecision = ::decide,
) {
    /** What the next evaluation reads, its `CRLITE` generation the rig's engine's ([servedBy]). */
    var generation: GenerationSnapshot = generation.servedBy(engine)
        set(value) {
            field = value.servedBy(engine)
        }

    var lifecycle: RevoktLifecycle = RevoktLifecycle.STARTED
    var indexed: IndexedSnapshot? = indexed(f.snapshot, WalkerHarness.SNAPSHOT_ID)
    var lifecycleReads = 0
    var anchorReads = 0
    var generationReads = 0
    var policyReads = 0
    var verifications = 0

    private val sym = SymVerifier(f.ok, f.unsupported)

    private val counting =
        object : SignatureVerifier {
            override fun verify(
                sigAlg: ByteArray,
                spki: ByteArray,
                message: ByteArray,
                signature: ByteArray,
            ): VerifyResult {
                verifications++
                return sym.verify(sigAlg, spki, message, signature)
            }

            override fun unsupportedOids(): Set<String> = sym.unsupportedOids()
        }

    private val core: RevoktEvaluator =
        RevoktEvaluator(
            lifecycle = { lifecycle.also { lifecycleReads++ } },
            anchors = { indexed.also { anchorReads++ } },
            generation = { this.generation.also { generationReads++ } },
            policy = { policy.form.also { policyReads++ } },
            engine = engine,
            walk =
                DecideInputs(
                    verifier(counting),
                    sym.unsupportedOids(),
                    lruMap(RevoktLimits.CROSS_CALL_MEMO_ENTRIES),
                    fallback,
                ),
            clock = clock,
            logger = { level, message, _ -> logged += level to message },
            deciders =
                Deciders(
                    presented = { chain, index, snapshot, context ->
                        decidePresented(chain, index, snapshot, context).also { last = it }
                    },
                    verified = { path, index, snapshot, asks, verifies ->
                        decideVerified(path, index, snapshot, asks, verifies).also {
                            last =
                                it
                        }
                    },
                ),
        )

    val evaluator: Evaluator = core

    /** Every line the evaluator logged, with its level. */
    val logged = ArrayList<Pair<LogLevel, String>>()

    private var last: PathDecision? = null
    private val details = IdentityHashMap<Verdict, PathDetail?>()

    fun evaluate(request: EvaluationRequest): Verdict {
        last = null
        return evaluator.evaluate(request).also { details[it] = last?.detail }
    }

    /** The `PathDetail` of [verdict], one this rig returned; null when its evaluation reached no decision. */
    fun detailOrNull(verdict: Verdict): PathDetail? {
        check(details.containsKey(verdict)) { "not a verdict of this rig" }
        return details[verdict]
    }

    /** The `PathDetail` of [verdict], one this rig returned that reached a decision. */
    fun detail(verdict: Verdict): PathDetail = checkNotNull(detailOrNull(verdict)) { "no decision for $verdict" }

    /** [presented] (default: the fixture's chain) as a request for [host]. */
    fun presented(
        presented: List<ByteArray>,
        host: String? = null,
    ): Verdict =
        evaluate(
            EvaluationRequest
                .Builder()
                .presented(presented)
                .host(host)
                .build(),
        )

    /**
     * A trust manager's evaluation of [presented] at [host] (`RevoktEvaluator.handshake`, spec §5.1 flow steps 2 and 3)
     * over the rig's current index, read once here as the trust manager reads its snapshot.
     */
    fun handshake(
        presented: List<ByteArray>,
        host: String? = null,
    ): Verdict = handshakeOf(ByteChain(presented), host)

    /** [handshake] over [certificates], which `decide` reads inside the evaluation, as a trust manager's are. */
    fun handshakeOf(
        certificates: PresentedCertificates,
        host: String? = null,
    ): Verdict {
        last = null
        val index = checkNotNull(indexed).also { anchorReads++ }
        return core.handshake(certificates, host, index).verdict.also { details[it] = last?.detail }
    }

    /**
     * The trust managers' [Handshakes] over this rig's evaluator, counting on [counters], emitting to [listeners] and
     * reading the shadow policy pair from [shadow] and the policy pair from [policy] (by default the rig's policy at
     * epoch 0).
     */
    fun handshakes(
        counters: StatusCounters,
        listeners: Listeners,
        shadow: () -> RevoktPolicy? = { null },
        policy: () -> PolicyPair<RevoktPolicy> = { PolicyPair(this.policy.also { policyReads++ }, 0) },
        clock: () -> Long = { NOW },
    ): Handshakes =
        Handshakes(core, counters, listeners, clock, shadow, policy) { generation.also { generationReads++ } }

    companion object {
        /** The snapshot of [anchors] with [id], and its index. */
        fun indexed(
            anchors: List<ByteArray>,
            id: Long,
            origins: AnchorOrigins = AnchorOrigins.NONE,
        ): IndexedSnapshot =
            IndexedSnapshot(
                AnchorSnapshot
                    .Builder()
                    .id(id)
                    .sha256(ByteArray(32))
                    .anchors(anchors)
                    .createdMillis(NOW)
                    .build(),
                CandidateIndex(anchors),
                shipped = lazyOf(origins),
            )
    }
}
