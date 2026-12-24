// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.crlite.CrliteGeneration
import dev.revokt.engine.crlite.awaitDrain
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.isFatal
import kotlinx.coroutines.CompletableDeferred
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.Volatile

/**
 * The default [RevocationEngine] (spec §3.2, §6): the `clubcard` port over every filter of a generation, each consulted
 * by its own coverage. Reads [FilterFormat.V3] and [FilterFormat.V4] as served, detecting each filter's encoding from
 * its prefix (§6.3), and never transcodes. A generation is immutable once prepared, so a query holding the previous
 * generation finishes on it after [activate] swaps it out.
 *
 * [prepare] throws [IllegalArgumentException] on a corrupt generation or a format outside [formats], and
 * [IllegalStateException] after [close]; [activate] throws [IllegalArgumentException] for a prepared generation from
 * another engine, and [IllegalStateException] after [close] or for one already activated or discarded.
 *
 * The internal constructor is the tests' seam (a drain limit, and a hook run before evaluation). It is public in
 * bytecode, so Java can reach it; the hook runs inside evaluation's catch, so only a fatal error of it leaves a query.
 *
 * Internal to revokt with the seam it implements: `Revokt` defaults to it.
 */
@RevoktInternalApi
public class KotlinRevocationEngine internal constructor(
    private val drainMillis: Long,
    private val beforeEvaluate: (() -> Unit)?,
) : RevocationEngine {
    public constructor() : this(RevoktLimits.ENGINE_CLOSE_DRAIN, null)

    @Volatile private var live: CrliteGeneration? = null

    /**
     * The number of queries (the engine's and its prepared generations') and activations in flight, with [CLOSING] set
     * once close() starts: one word, so nothing slips between the flag and the count.
     */
    private val gate = AtomicInteger(0)

    /** Set by the first close() only, so close() is idempotent. */
    private val closeOnce = AtomicInteger(0)

    @Volatile private var closed = false
    private val drained = CompletableDeferred<Unit>()

    // Read-only (a Java caller cannot clear it), and explicit: a format added to the growable enum is not read here.
    override val formats: Set<FilterFormat> =
        buildSet {
            add(FilterFormat.V3)
            add(FilterFormat.V4)
        }

    /** `"kotlin"` (spec §3.2 "Seam"). */
    override val name: String get() = "kotlin"

    private val closing: Boolean get() = gate.get() and CLOSING != 0

    override val coverageEndMillis: Long? get() = live?.coverageEndMillis

    override fun prepare(generation: GenerationFiles): PreparedGeneration {
        check(!closing) { "the engine is closed" }
        // §3.2: other formats are never offered; refuse one anyway, since the enum is growable and formats is not.
        require(generation.format in formats) { "the engine does not read ${generation.format}" }
        return Prepared(this, CrliteGeneration.decode(generation))
    }

    /** Admitted through the gate like a query, so a concurrent close() waits for the swap and then drops it. */
    override fun activate(prepared: PreparedGeneration) {
        require(prepared is Prepared && prepared.engine === this) { "$prepared was not prepared by this engine" }
        val entered = gate.incrementAndGet()
        try {
            check(entered and CLOSING == 0) { "the engine is closed" }
            check(prepared.state.compareAndSet(Prepared.READY, Prepared.ACTIVE)) {
                val why = if (prepared.state.get() == Prepared.ACTIVE) "has already been activated" else "was discarded"
                "${prepared.generationId} $why"
            }
            live = prepared.generation
            // Admitted before close() but stalled past its drain limit: close() has already dropped the generation.
            if (closed) live = null
        } finally {
            leave()
        }
    }

    override fun clear() {
        live = null
    }

    override fun query(q: CrliteQuery): CrliteQueryResult =
        gated { live?.let { evaluate(it, q, beforeEvaluate) } ?: CrliteQueryResult.NO_DATA }

    /** [answer] through the close gate, for the live generation's queries and every prepared one's. */
    private inline fun gated(answer: () -> CrliteQueryResult): CrliteQueryResult {
        val entered = gate.incrementAndGet()
        try {
            if (entered and CLOSING != 0) return CrliteQueryResult.ENGINE_ERROR
            val result = answer()
            // A query still running when close() stopped waiting answers ENGINE_ERROR, whatever it found (spec §3.2).
            return if (closed) CrliteQueryResult.ENGINE_ERROR else result
        } finally {
            leave()
        }
    }

    /** Leaves the gate; exactly CLOSING left means close() has started and nothing is in flight. */
    private fun leave() {
        if (gate.decrementAndGet() == CLOSING) drained.complete(Unit)
    }

    /**
     * Idempotent. Refuses new queries at once, waits for in-flight ones at most [RevoktLimits.ENGINE_CLOSE_DRAIN], then
     * drops the generation. On the JVM an interrupt ends the wait early and stays set on the thread; close() never
     * throws for it, and the engine is closed either way.
     */
    override fun close() {
        if (!closeOnce.compareAndSet(0, 1)) return
        val inFlight = gate.addAndGet(CLOSING) - CLOSING
        try {
            if (inFlight > 0) awaitDrain(drained, drainMillis)
        } finally {
            closed = true
            live = null
        }
    }

    override fun toString(): String = "KotlinRevocationEngine(live=${live?.generationId})"

    private class Prepared(
        val engine: KotlinRevocationEngine,
        val generation: CrliteGeneration,
    ) : PreparedGeneration {
        val state = AtomicInteger(READY)

        override val generationId: String get() = generation.generationId

        override val coverageEndMillis: Long? get() = generation.coverageEndMillis

        override fun query(q: CrliteQuery): CrliteQueryResult =
            engine.gated {
                if (state.get() == DISCARDED) {
                    CrliteQueryResult.ENGINE_ERROR
                } else {
                    evaluate(generation, q, engine.beforeEvaluate)
                }
            }

        /** Discards an unactivated generation; a no-op once it is active. */
        override fun close() {
            state.compareAndSet(READY, DISCARDED)
        }

        override fun toString(): String = "PreparedGeneration($generationId)"

        companion object {
            const val READY = 0
            const val ACTIVE = 1
            const val DISCARDED = 2
        }
    }

    private companion object {
        /** A bit above any realistic number of concurrent queries. */
        private const val CLOSING = 1 shl 30

        /**
         * The aggregate, mapped so a throw from a filter (or from the test seam's [hook]) is
         * [CrliteQueryResult.ENGINE_ERROR]; only a fatal error ([isFatal]) propagates.
         */
        @Suppress("TooGenericExceptionCaught") // §3.2: any throw but a fatal error is an engine error.
        fun evaluate(
            generation: CrliteGeneration,
            q: CrliteQuery,
            hook: (() -> Unit)?,
        ): CrliteQueryResult =
            try {
                hook?.invoke()
                generation.query(q)
            } catch (t: Throwable) {
                absorb(t)
                CrliteQueryResult.ENGINE_ERROR
            }
    }
}
