// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.GenerationFiles
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi

/**
 * The cross-engine comparison of test-plan.md §9.3 (#142): one generation prepared on two engines, every query asked of
 * both, the answers compared under spec §3.2's equivalence classes. `REVOKED`, `NOT_REVOKED` and `NO_DATA` compare
 * exactly; `NOT_COVERED`, `NOT_ENROLLED` and `NO_SCTS` are one class; `ENGINE_ERROR` is a failure on either side, so
 * no input is abstained. A generation one engine refuses at `prepare` and the
 * other loads is a decode-only asymmetry (spec §6.3), recorded as `FAILED`-vs-loaded and never compared as verdicts.
 */
internal object CrossEngine {
    /** Spec §3.2's equivalence classes. */
    enum class Answer { REVOKED, NOT_REVOKED, NO_DATA, NON_ANSWER }

    /** The class of [result]; null for `ENGINE_ERROR`, a failure. A value the enum adds stops this compiling. */
    fun classOf(result: CrliteQueryResult): Answer? =
        when (result) {
            CrliteQueryResult.REVOKED -> {
                Answer.REVOKED
            }

            CrliteQueryResult.NOT_REVOKED -> {
                Answer.NOT_REVOKED
            }

            CrliteQueryResult.NO_DATA -> {
                Answer.NO_DATA
            }

            CrliteQueryResult.NOT_COVERED, CrliteQueryResult.NOT_ENROLLED, CrliteQueryResult.NO_SCTS -> {
                Answer.NON_ANSWER
            }

            CrliteQueryResult.ENGINE_ERROR -> {
                null
            }
        }

    /** One query the engines answer in different classes, or that either answers with no class. */
    class Disagreement(
        val generation: String,
        val query: CrliteQuery,
        val first: Pair<String, CrliteQueryResult>,
        val second: Pair<String, CrliteQueryResult>,
    ) {
        override fun toString(): String =
            "$generation: $query: ${first.first} ${first.second}, ${second.first} ${second.second}"
    }

    /** What one generation gave. */
    sealed interface Outcome {
        val generation: String
    }

    /** Both engines loaded [generation]: each engine's answer to each query, in query order. */
    class Compared(
        override val generation: String,
        val queries: List<CrliteQuery>,
        val first: Pair<String, List<CrliteQueryResult>>,
        val second: Pair<String, List<CrliteQueryResult>>,
    ) : Outcome {
        val disagreements: List<Disagreement> =
            queries.indices
                .filter { i ->
                    val a = classOf(first.second[i])
                    a == null || a != classOf(second.second[i])
                }.map { i ->
                    Disagreement(
                        generation,
                        queries[i],
                        first.first to first.second[i],
                        second.first to second.second[i],
                    )
                }

        /** The queries per class both engines agree on. */
        val agreed: Map<Answer, Int> =
            queries.indices
                .mapNotNull { i -> classOf(first.second[i])?.takeIf { it == classOf(second.second[i]) } }
                .groupingBy { it }
                .eachCount()
    }

    /**
     * At least one engine refused [generation] at `prepare`: [failed] names each such engine with what it threw, and
     * [loaded] the engine that loaded it, if any (spec §6.3's `FAILED`-vs-loaded). Nothing is compared.
     */
    class Refused(
        override val generation: String,
        val failed: Map<String, String>,
        val loaded: String?,
    ) : Outcome {
        override fun toString(): String =
            if (loaded == null) {
                "$generation: refused by every engine: $failed"
            } else {
                "$generation: FAILED-vs-loaded: ${failed.entries.single().let { "${it.key} FAILED (${it.value})" }}, " +
                    "$loaded loaded"
            }
    }

    /**
     * Prepares [files] on [first] and [second], asks each prepared generation every query of [queries] (in parallel:
     * both engines answer concurrent queries), and discards both. A refusal at `prepare` is a [Refused]; a throw from a
     * query is not caught, since `query` never throws.
     */
    fun compare(
        generation: String,
        files: GenerationFiles,
        first: RevocationEngine,
        second: RevocationEngine,
        queries: List<CrliteQuery>,
    ): Outcome {
        val prepared = listOf(first, second).map { engine -> engine to runCatching { engine.prepare(files) } }
        try {
            val failed =
                prepared
                    .filter { it.second.isFailure }
                    .associate { (engine, result) -> engine.name to result.exceptionOrNull().toString() }
            if (failed.isNotEmpty()) {
                return Refused(generation, failed, prepared.firstOrNull { it.second.isSuccess }?.first?.name)
            }
            val (a, b) = prepared.map { (engine, result) -> engine.name to answers(result.getOrThrow(), queries) }
            return Compared(generation, queries, a, b)
        } finally {
            prepared.forEach { it.second.getOrNull()?.close() }
        }
    }

    /**
     * The suite's failures over [outcomes]: every disagreement, with its query named, and every generation no engine
     * loaded (nothing compared). A [Refused] with one engine loaded is recorded, not a failure (spec §6.3).
     */
    fun failures(outcomes: List<Outcome>): List<String> =
        outcomes.flatMap { o ->
            when (o) {
                is Compared -> o.disagreements.map { it.toString() }
                is Refused -> if (o.loaded == null) listOf(o.toString()) else emptyList()
            }
        }

    /** One line per generation: the queries agreed per class, or the refusal. */
    fun report(outcomes: List<Outcome>): String =
        outcomes.joinToString("\n") { o ->
            when (o) {
                is Compared -> {
                    "${o.generation}: ${o.queries.size} queries, agreed ${o.agreed.toSortedMap()}, " +
                        "${o.disagreements.size} disagreements"
                }

                is Refused -> {
                    o.toString()
                }
            }
        }

    private fun answers(
        prepared: PreparedGeneration,
        queries: List<CrliteQuery>,
    ): List<CrliteQueryResult> = queries.parallelStream().map(prepared::query).toList()
}
