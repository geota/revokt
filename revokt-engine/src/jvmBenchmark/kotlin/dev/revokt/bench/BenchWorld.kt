// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.bench

import dev.revokt.CrliteQuery
import dev.revokt.Dataset
import dev.revokt.Deciders
import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.Freshness
import dev.revokt.KotlinRevocationEngine
import dev.revokt.RevoktEvaluator
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.runtime.Handshakes
import dev.revokt.engine.runtime.Listeners
import dev.revokt.engine.runtime.PolicyPair
import dev.revokt.engine.runtime.StatusCounters
import dev.revokt.engine.runtime.TrustManagerCaches
import dev.revokt.engine.walker.DecideInputs
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.lruMap
import dev.revokt.verify.JcaSignatureVerifier
import java.security.cert.X509Certificate

/**
 * One generation's evaluation world (#146): the Kotlin engine with [generation] prepared and activated, the platform's
 * anchor snapshot, the default policy, the JCA verifier and the evaluator and handshakes over them, wired as
 * `CrliteRuntime.evaluators` wires a running `Revokt`, with no PKIX fallback (an honest chain never reaches it). The
 * clock is [BenchInputs.NOW].
 */
internal class BenchWorld(
    val generation: BenchGeneration,
    val indexed: IndexedSnapshot,
    honest: Collection<CrliteQuery>,
) : AutoCloseable {
    val engine: KotlinRevocationEngine = KotlinRevocationEngine()
    private val snapshot: GenerationSnapshot

    init {
        val files = generation.files(honest)
        engine.activate(engine.prepare(files))
        val crlite =
            DatasetGeneration(
                generationId = files.generationId,
                freshness = Freshness.RECORD_LAST_MODIFIED,
                fromSeed = false,
                sourceTimestampMillis = files.sourceTimestampMillis,
                seedFormat = null,
                pending = false,
                staleGateOpen = true,
            )
        snapshot = GenerationSnapshot(1, mapOf(Dataset.CRLITE to crlite), engine.coverageEndMillis)
    }

    /** Signature verifications through any evaluator of this world, since the last [take]. */
    val verifications: Counter = Counter()

    /** The decision of the latest walk through any evaluator of this world; a path-cache hit walks nothing. */
    var lastDecision: PathDecision? = null

    /**
     * A fresh evaluator over a new JCA verifier and an empty cross-call memo: what a `Revokt` has before its first
     * handshake, so a chain's first evaluation is first contact (spec §2 goal 5), with no memo hit and no cached key.
     */
    fun freshEvaluator(): RevoktEvaluator = evaluator(JcaSignatureVerifier())

    /** One evaluator over one verifier and memo, shared by every call: a running `Revokt`'s. */
    val evaluator: RevoktEvaluator = freshEvaluator()

    private var policyEpoch = 0L

    /** The trust managers' handshakes over [evaluator], counting and emitting as a running `Revokt`'s do. */
    val handshakes: Handshakes =
        StatusCounters().let { counters ->
            Handshakes(
                evaluator,
                counters,
                Listeners(counters),
                { BenchInputs.NOW },
                { PolicyPair(null, 0) },
                { PolicyPair(RevoktPolicy.DEFAULT, policyEpoch) },
                { snapshot },
            )
        }

    /**
     * Flow steps 2 and 3 of a trust manager's handshake of [chain] through [caches] (spec §5.1): each call under a new
     * policy epoch, as after a policy setter call, so the verdict cache misses and the path cache answers decision
     * steps 1 to 6; steps 7 and 8 and the verdict-cache put run in full.
     */
    fun handshake(
        chain: Array<X509Certificate>,
        caches: TrustManagerCaches,
    ): Verdict =
        handshakes.evaluate(
            chain,
            null,
            indexed,
            Enforcement.ENFORCE,
            policyPair = PolicyPair(RevoktPolicy.DEFAULT, ++policyEpoch),
            caches = caches,
        )

    private fun evaluator(verifier: SignatureVerifier): RevoktEvaluator {
        val counted = CountingVerifier(verifier, verifications)
        return RevoktEvaluator(
            lifecycle = { RevoktLifecycle.STARTED },
            anchors = { indexed },
            generation = { snapshot },
            policy = { RevoktPolicy.DEFAULT.form },
            engine = engine,
            walk =
                DecideInputs(
                    counted,
                    verifier.unsupportedOids(),
                    lruMap(RevoktLimits.CROSS_CALL_MEMO_ENTRIES),
                    null,
                ),
            clock = { BenchInputs.NOW },
            deciders =
                Deciders(
                    presented = { chain, index, anchors, context ->
                        decide(chain, index, anchors, context).also { lastDecision = it }
                    },
                ),
        )
    }

    override fun close() {
        engine.close()
    }

    companion object {
        /** The world of the generation named [key] (a JMH parameter), over the platform's anchors. */
        fun of(key: String): BenchWorld {
            val indexed = BenchInputs.indexed(BenchInputs.platformAnchors())
            return BenchWorld(BenchGeneration.valueOf(key.uppercase()), indexed, honestQueries(indexed).values)
        }

        /** [chain] as an `Evaluator.evaluate` request. */
        fun request(chain: List<ByteArray>): EvaluationRequest = EvaluationRequest.Builder().presented(chain).build()

        /**
         * The CRLite query decision step 7 makes for each honest chain (its first leaf-issuer key), from a walk over
         * [indexed]: the synthetic `default` generation is built around them.
         */
        fun honestQueries(indexed: IndexedSnapshot): Map<String, CrliteQuery> {
            val verifier = JcaSignatureVerifier()
            val inputs = DecideInputs(verifier, verifier.unsupportedOids(), lruMap(1), null)
            return BenchInputs.CHAINS.associateWith { host ->
                val d =
                    decide(BenchInputs.chain(host), indexed.index, indexed.snapshot, inputs.at(BenchInputs.NOW, false))
                CrliteQuery
                    .Builder()
                    .issuerSpkiHash(d.issuerKeys.first().toByteArray())
                    .serial(checkNotNull(d.serial) { "$host: no leaf serial" })
                    .scts(d.scts)
                    .build()
            }
        }
    }
}

/** A plain counter. */
internal class Counter {
    private var count = 0

    fun increment() {
        count++
    }

    /** The count since the last call, which resets it. */
    fun take(): Int = count.also { count = 0 }
}

/** [delegate], counting each `verify` call on [counter]: the walk's verifications (spec §5.1 "Cost"). */
private class CountingVerifier(
    private val delegate: SignatureVerifier,
    private val counter: Counter,
) : SignatureVerifier {
    override fun verify(
        sigAlg: ByteArray,
        spki: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): VerifyResult {
        counter.increment()
        return delegate.verify(sigAlg, spki, message, signature)
    }

    override fun unsupportedOids(): Set<String> = delegate.unsupportedOids()
}
