// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.ChainSource
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.Finding
import dev.revokt.PathReason
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktStatus
import dev.revokt.Rule
import dev.revokt.UnevaluatedReason
import dev.revokt.Verdict
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicLongArray
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.atomic.LongAdder

/**
 * One `Revokt`'s counters behind `revokt.status()` (spec §4 `RevoktStatus`, §5.1 flow step 3a). Lock-free: each
 * counter is its own atomic, so a [status] snapshot is cheap and not atomic across counters.
 *
 * - [apply] counts one verdict, once per trust-manager handshake that reached flow step 3, after step 3a and never
 *   inside an evaluation: `Evaluator.evaluate` counts nothing (B32). `rejects` advances under `ENFORCE` only and
 *   `wouldRejects` under `OBSERVE` only, both on `Verdict.rule`; `shadowWouldRejects` under both, on the shadow
 *   verdict's rule, and nothing else from the shadow verdict.
 * - [unevaluated] counts a handshake that returned after flow step 1 without reaching step 2; monotonic since
 *   `build()`, and the one group [freeze] leaves live.
 * - [storeFailures] adds the data path's store faults (spec §6.5), from `start()` on.
 * - [droppedEvent], [droppedRejectedEvent] and [listenerFailure] count the listener ring's drops and the listeners'
 *   throws ([Listeners], spec §5.1 "Listeners" and flow step 3b).
 * - [readinessWait] counts a flow step 0 wait (spec §5.1 "Readiness"), and [apply] counts `pendingAllows` per dataset
 *   a verdict found pending.
 * - [freeze], at `close()`, fixes every other counter at its value then: a [status] after it reads that value, whatever
 *   a handshake still in flight applies later.
 * - [apply] with `verdictCacheHit` counts a verdict-cache hit (`verdictCacheHits`), every trust manager's.
 */
@RevoktInternalApi
public class StatusCounters internal constructor() {
    private val evaluations = LongAdder()
    private val rejects = AtomicLongArray(RULES.size)
    private val wouldRejects = AtomicLongArray(RULES.size)
    private val shadowWouldRejects = AtomicLongArray(RULES.size)
    private val fired = AtomicLongArray(RULES.size)
    private val exempted = AtomicLongArray(RULES.size)
    private val noData = AtomicLongArray(DATASETS.size)
    private val stale = AtomicLongArray(DATASETS.size)
    private val reasons = AtomicLongArray(REASONS.size)
    private val chainSources = AtomicLongArray(SOURCES.size)
    private val fallbackUsed = LongAdder()
    private val verifierErrors = LongAdder()
    private val candidatesDropped = LongAdder()
    private val verdictCacheHits = LongAdder()
    private val storeFailures = AtomicLong()
    private val unevaluated = AtomicLongArray(UNEVALUATED.size)
    private val droppedEvents = LongAdder()
    private val droppedRejectedEvents = LongAdder()
    private val listenerFailures = LongAdder()
    private val readinessWaits = LongAdder()
    private val readinessTimeouts = LongAdder()
    private val readinessWaitNanos = LongAdder()
    private val pendingAllows = AtomicLongArray(DATASETS.size)

    /** Every counter but [unevaluated] and `trustManagerCount`, as [freeze] found them; null before. */
    private val frozen = AtomicReference<RevoktStatus?>(null)

    /**
     * Counts [evaluation]'s verdict and its shadow verdict, applied under [enforcement] (spec §5.1 flow step 3a); `OFF`
     * never gets here. A [verdictCacheHit] counts `verdictCacheHits` and every counter a miss counts but
     * `pendingAllows`, which counts verdicts computed (spec §4 `RevoktStatus`, §5.1 flow step 2).
     */
    public fun apply(
        evaluation: Evaluation,
        enforcement: Enforcement,
        verdictCacheHit: Boolean = false,
    ) {
        val verdict = evaluation.verdict
        evaluations.increment()
        if (verdictCacheHit) verdictCacheHits.increment()
        verdict.rule?.let {
            when (enforcement) {
                Enforcement.ENFORCE -> rejects.incrementAndGet(it.ordinal)

                Enforcement.OBSERVE -> wouldRejects.incrementAndGet(it.ordinal)

                // Under OFF flow steps 2 to 4 do not run, so no verdict is applied.
                Enforcement.OFF -> Unit
            }
        }
        // The shadow counts its rejects under ENFORCE and OBSERVE alike, and touches no other counter.
        if (enforcement != Enforcement.OFF) {
            evaluation.shadowVerdict?.rule?.let { shadowWouldRejects.incrementAndGet(it.ordinal) }
        }
        verdict.rules.forEach { fired.incrementAndGet(it.ordinal) }
        findings(verdict)
        dataStates(verdict, computed = !verdictCacheHit)
        // noIssuer and parseFailed, by the reported reason: a path of that status always fires its rule, so each sums
        // to its fired count. One array over every PathReason; RevoktStatus keeps each map to its status's reasons.
        verdict.path.reason?.let { reasons.incrementAndGet(it.ordinal) }
        chainSources.incrementAndGet(verdict.path.source.ordinal)
        evaluation.detail?.let {
            if (it.usedFallback) fallbackUsed.increment()
            candidatesDropped.add(it.candidatesDropped.toLong())
        }
    }

    /** `exempted` per `Finding.Exempted` rule, `verifierErrors` per `Finding.VerifierError`. */
    private fun findings(verdict: Verdict) {
        for (finding in verdict.findings) {
            when (finding) {
                is Finding.Exempted -> exempted.incrementAndGet(finding.rule.ordinal)
                is Finding.VerifierError -> verifierErrors.increment()
                else -> Unit
            }
        }
    }

    /**
     * `noData` per data state that fired `NO_DATA`, `stale` per data state with its loud flag set, and `pendingAllows`
     * per data state that was pending, so the verdict was [computed] without that dataset's data (spec §4
     * `RevoktStatus`: verdict-cache misses only).
     */
    private fun dataStates(
        verdict: Verdict,
        computed: Boolean,
    ) {
        for ((dataset, state) in verdict.dataStates) {
            if (Rule.NO_DATA in state.rules) noData.incrementAndGet(dataset.ordinal)
            if (state.stale) stale.incrementAndGet(dataset.ordinal)
            if (state.pending && computed) pendingAllows.incrementAndGet(dataset.ordinal)
        }
    }

    /** Counts a handshake that returned after flow step 1 for [reason] (spec §5.1 "Lifecycle"). */
    public fun unevaluated(reason: UnevaluatedReason) {
        unevaluated.incrementAndGet(reason.ordinal)
    }

    /** Adds [count] store faults (spec §6.5), each counted once by the step that found it. */
    internal fun storeFailures(count: Int) {
        if (count > 0) storeFailures.addAndGet(count.toLong())
    }

    /** An `Accepted`-priority event the full listener ring dropped (spec §5.1 "Listeners"). */
    internal fun droppedEvent() {
        droppedEvents.increment()
    }

    /** A `Rejected`-priority event the full side queue dropped (spec §5.1 "Listeners"). */
    internal fun droppedRejectedEvent() {
        droppedRejectedEvents.increment()
    }

    /** A listener's throw, or its executor's (spec §5.1 flow step 3b and "Listeners"). */
    internal fun listenerFailure() {
        listenerFailures.increment()
    }

    /**
     * One flow step 0 wait (spec §5.1 "Readiness"): a handshake that found the data not ready and waited [nanos] on the
     * readiness future, until it completed, until `dataDeadline` ([timedOut]), or until an interrupt.
     */
    public fun readinessWait(
        nanos: Long,
        timedOut: Boolean,
    ) {
        readinessWaits.increment()
        if (timedOut) readinessTimeouts.increment()
        readinessWaitNanos.add(nanos.coerceAtLeast(0))
    }

    /** The store faults counted so far. */
    internal val storeFailureCount: Long get() = storeFailures.get()

    /** Fixes every counter but `unevaluated` at its current value (spec §5.1 `close()`); a second call keeps the first. */
    public fun freeze() {
        if (frozen.get() == null) frozen.compareAndSet(null, live().build())
    }

    /** The snapshot `revokt.status()` returns, with the instance's [trustManagerCount]. */
    public fun status(trustManagerCount: Int): RevoktStatus =
        (frozen.get()?.newBuilder() ?: live())
            .also { b ->
                b.unevaluated = UNEVALUATED.associateWith { unevaluated.get(it.ordinal) }
                b.trustManagerCount = trustManagerCount
            }.build()

    /** The live counters, as a builder. */
    private fun live(): RevoktStatus.Builder =
        RevoktStatus.Builder().also { b ->
            b.evaluations = evaluations.sum()
            b.rejects = RULES.associateWith { rejects.get(it.ordinal) }
            b.wouldRejects = RULES.associateWith { wouldRejects.get(it.ordinal) }
            b.shadowWouldRejects = RULES.associateWith { shadowWouldRejects.get(it.ordinal) }
            b.fired = RULES.associateWith { fired.get(it.ordinal) }
            b.exempted = RULES.associateWith { exempted.get(it.ordinal) }
            b.noData = DATASETS.associateWith { noData.get(it.ordinal) }
            b.stale = DATASETS.associateWith { stale.get(it.ordinal) }
            val byReason = REASONS.associateWith { reasons.get(it.ordinal) }
            b.noIssuer = byReason
            b.parseFailed = byReason
            b.chainSources = SOURCES.associateWith { chainSources.get(it.ordinal) }
            b.fallbackUsed = fallbackUsed.sum()
            b.verifierErrors = verifierErrors.sum()
            b.candidatesDropped = candidatesDropped.sum()
            b.verdictCacheHits = verdictCacheHits.sum()
            b.storeFailures = storeFailures.get()
            b.droppedEvents = droppedEvents.sum()
            b.droppedRejectedEvents = droppedRejectedEvents.sum()
            b.listenerFailures = listenerFailures.sum()
            b.readinessWaits = readinessWaits.sum()
            b.readinessTimeouts = readinessTimeouts.sum()
            b.readinessWaitNanosTotal = readinessWaitNanos.sum()
            b.pendingAllows = DATASETS.associateWith { pendingAllows.get(it.ordinal) }
        }

    private companion object {
        val RULES = Rule.entries
        val DATASETS = Dataset.entries
        val REASONS = PathReason.entries
        val SOURCES = ChainSource.entries
        val UNEVALUATED = UnevaluatedReason.entries
    }
}
