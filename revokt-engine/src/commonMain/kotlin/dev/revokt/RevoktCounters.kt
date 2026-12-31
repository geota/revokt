// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.policy.reasonsOf

/**
 * A snapshot of one `Revokt`'s counters (spec §4 `revokt.counters()`): cheap to take, and not atomic across counters.
 * [unevaluated] is monotonic since `build()` and the one group that still advances in `CREATED`, after `close()` and
 * under `OFF`; every other counter is monotonic since `start()` and frozen after `close()`. Every map is zero-filled
 * over its key set: the rule-keyed maps over `Rule.entries`, the dataset-keyed maps over `Dataset.entries`, [noIssuer]
 * and [parseFailed] over the `PathReason`s of their status, [chainSources] over `ChainSource.entries` and
 * [unevaluated] over `UnevaluatedReason.entries`.
 *
 * Counters advance once per applied verdict (spec §5.1 flow step 3a), a handshake's or a `Revokt.evaluate` call's, never
 * inside `Evaluator.evaluate`, which counts nothing. An output type: a value with a private constructor and an internal
 * builder, equal by content except [dataWaitNanosTotal], a timing field.
 */
public class RevoktCounters private constructor(
    builder: Builder,
) {
    // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
    // fields are added (the class is growable).

    /** Verdicts applied. */
    public val evaluations: Long = builder.evaluations

    /** `Rejected` verdicts by `Verdict.rejectingRule`, under `ENFORCE` only, those of `Revokt.evaluate` included. */
    public val rejects: Map<Rule, Long> = filled(builder.rejects, Rule.entries)

    /** `Rejected` verdicts by `Verdict.rejectingRule`, under `OBSERVE` only: what `ENFORCE` would have rejected. */
    public val wouldRejects: Map<Rule, Long> = filled(builder.wouldRejects, Rule.entries)

    /** The shadow policy's `Rejected` verdicts by rule, under `ENFORCE` and `OBSERVE`. */
    public val shadowWouldRejects: Map<Rule, Long> = filled(builder.shadowWouldRejects, Rule.entries)

    /** Each rule in `Verdict.firedRules`, whatever its outcome, exempted ones included. */
    public val fired: Map<Rule, Long> = filled(builder.fired, Rule.entries)

    /** Each `Finding.Exempted` rule. */
    public val exempted: Map<Rule, Long> = filled(builder.exempted, Rule.entries)

    /** Verdicts whose data state for the dataset fired `NO_DATA`. */
    public val noData: Map<Dataset, Long> = filled(builder.noData, Dataset.entries)

    /** Verdicts whose data state for the dataset had its loud `stale` flag set. */
    public val stale: Map<Dataset, Long> = filled(builder.stale, Dataset.entries)

    /** `fired[NO_ISSUER]` by the reported reason, after the `PLATFORM_ONLY` promotion. */
    public val noIssuer: Map<PathReason, Long> = filled(builder.noIssuer, reasonsOf(PathStatus.NO_ISSUER))

    /** `fired[PARSE_FAILED]` by reason: its values sum to `fired[PARSE_FAILED]`. */
    public val parseFailed: Map<PathReason, Long> = filled(builder.parseFailed, reasonsOf(PathStatus.PARSE_FAILED))

    /** Verdicts by `Finding.Path.source`. */
    public val chainSources: Map<ChainSource, Long> = filled(builder.chainSources, ChainSource.entries)

    /** Verdicts whose decision evaluated a PKIX fallback path, `Found` or `Budget`. */
    public val fallbackUsed: Long = builder.fallbackUsed

    /** `Finding.VerifierError` findings; `FallbackNotUsed` is not counted. */
    public val verifierErrors: Long = builder.verifierErrors

    /** Presented certificates the parser rejected, or whose read threw, which the walker never saw. */
    public val candidatesDropped: Long = builder.candidatesDropped

    /** Store faults the data path counted, each once (spec §5.1, §6.5); the next install heals them. */
    public val storeFailures: Long = builder.storeFailures

    /** The trust managers this instance holds. */
    public val trustManagerCount: Int = builder.trustManagerCount

    /**
     * `Accepted`-priority events the full listener ring dropped before every listener had read them (spec §5.1
     * "Listeners"): the ring never drops a `Rejected`-priority one, it moves it to the side queue.
     */
    public val droppedEvents: Long = builder.droppedEvents

    /**
     * `Rejected`-priority events (a `Rejected` verdict, or one carrying `Finding.Exempted`) the full side queue dropped
     * before every listener had read them; not counted in [droppedEvents].
     */
    public val droppedRejectedEvents: Long = builder.droppedRejectedEvents

    /** Listener deliveries that threw, and listener submissions an executor refused. */
    public val listenerFailures: Long = builder.listenerFailures

    /**
     * Handshakes and `Revokt.evaluate` calls that passed the platform's checks (flow step 1) and that revokt did not
     * evaluate, on every trust manager, by reason; such a `Revokt.evaluate` call then throws, since it has no verdict. The
     * one group that still advances in `CREATED`, after `close()` and under `OFF`, so an operator can tell "no traffic"
     * from "not checking".
     */
    public val unevaluated: Map<UnevaluatedReason, Long> = filled(builder.unevaluated, UnevaluatedReason.entries)

    /** Handshakes that waited at flow step 0. */
    public val dataWaits: Long = builder.dataWaits

    /** Flow step 0 waits that timed out. */
    public val dataWaitTimeouts: Long = builder.dataWaitTimeouts

    /** The total time handshakes waited at flow step 0. A timing field, so not part of equality, hashing or `toString`. */
    public val dataWaitNanosTotal: Long = builder.dataWaitNanosTotal

    /**
     * Verdicts whose `dataStates` entry for the dataset was `pending`, accepted or rejected. One verdict can count for
     * several datasets. A handshake's verdict and a `Revokt.evaluate` call's count; `Evaluator.evaluate`'s and the shadow
     * policy's do not.
     */
    public val evaluationsWhilePending: Map<Dataset, Long> = filled(builder.evaluationsWhilePending, Dataset.entries)

    /** A builder holding this snapshot's values. */
    internal fun newBuilder(): Builder =
        Builder().also {
            it.evaluations = evaluations
            it.rejects = rejects
            it.wouldRejects = wouldRejects
            it.shadowWouldRejects = shadowWouldRejects
            it.fired = fired
            it.exempted = exempted
            it.noData = noData
            it.stale = stale
            it.noIssuer = noIssuer
            it.parseFailed = parseFailed
            it.chainSources = chainSources
            it.fallbackUsed = fallbackUsed
            it.verifierErrors = verifierErrors
            it.candidatesDropped = candidatesDropped
            it.storeFailures = storeFailures
            it.trustManagerCount = trustManagerCount
            it.droppedEvents = droppedEvents
            it.droppedRejectedEvents = droppedRejectedEvents
            it.listenerFailures = listenerFailures
            it.unevaluated = unevaluated
            it.dataWaits = dataWaits
            it.dataWaitTimeouts = dataWaitTimeouts
            it.dataWaitNanosTotal = dataWaitNanosTotal
            it.evaluationsWhilePending = evaluationsWhilePending
        }

    /**
     * Every field but the timing field, named, in declaration order: equality, hashing and [toString] all read this one
     * list.
     */
    private fun fields(): List<Pair<String, Any?>> =
        listOf(
            "evaluations" to evaluations,
            "rejects" to rejects,
            "wouldRejects" to wouldRejects,
            "shadowWouldRejects" to shadowWouldRejects,
            "fired" to fired,
            "exempted" to exempted,
            "noData" to noData,
            "stale" to stale,
            "noIssuer" to noIssuer,
            "parseFailed" to parseFailed,
            "chainSources" to chainSources,
            "fallbackUsed" to fallbackUsed,
            "verifierErrors" to verifierErrors,
            "candidatesDropped" to candidatesDropped,
            "storeFailures" to storeFailures,
            "trustManagerCount" to trustManagerCount,
            "droppedEvents" to droppedEvents,
            "droppedRejectedEvents" to droppedRejectedEvents,
            "listenerFailures" to listenerFailures,
            "unevaluated" to unevaluated,
            "dataWaits" to dataWaits,
            "dataWaitTimeouts" to dataWaitTimeouts,
            "evaluationsWhilePending" to evaluationsWhilePending,
        )

    override fun equals(other: Any?): Boolean = other is RevoktCounters && fields() == other.fields()

    override fun hashCode(): Int = fields().hashCode()

    override fun toString(): String =
        fields().joinToString(prefix = "RevoktCounters(", postfix = ")") { (name, value) -> "$name=$value" }

    /**
     * Builds a [RevoktCounters] for the runtime and tests: every counter 0 and every map empty until set; [build] fills
     * each map over its key set and copies it.
     */
    @RevoktInternalApi
    public class Builder {
        public var evaluations: Long = 0
        public var rejects: Map<Rule, Long> = emptyMap()
        public var wouldRejects: Map<Rule, Long> = emptyMap()
        public var shadowWouldRejects: Map<Rule, Long> = emptyMap()
        public var fired: Map<Rule, Long> = emptyMap()
        public var exempted: Map<Rule, Long> = emptyMap()
        public var noData: Map<Dataset, Long> = emptyMap()
        public var stale: Map<Dataset, Long> = emptyMap()
        public var noIssuer: Map<PathReason, Long> = emptyMap()
        public var parseFailed: Map<PathReason, Long> = emptyMap()
        public var chainSources: Map<ChainSource, Long> = emptyMap()
        public var fallbackUsed: Long = 0
        public var verifierErrors: Long = 0
        public var candidatesDropped: Long = 0
        public var storeFailures: Long = 0
        public var trustManagerCount: Int = 0
        public var droppedEvents: Long = 0
        public var droppedRejectedEvents: Long = 0
        public var listenerFailures: Long = 0
        public var unevaluated: Map<UnevaluatedReason, Long> = emptyMap()
        public var dataWaits: Long = 0
        public var dataWaitTimeouts: Long = 0
        public var dataWaitNanosTotal: Long = 0
        public var evaluationsWhilePending: Map<Dataset, Long> = emptyMap()

        public fun build(): RevoktCounters = RevoktCounters(this)
    }

    private companion object {
        /** A read-only copy of [counts] over exactly [keys], in their order, a missing key at 0. */
        fun <K> filled(
            counts: Map<K, Long>,
            keys: List<K>,
        ): Map<K, Long> = buildMap { keys.forEach { put(it, counts[it] ?: 0L) } }
    }
}
