// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.bench

import dev.revokt.DistrustCondition
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.policy.Answer
import dev.revokt.engine.policy.KeyFacts
import dev.revokt.engine.policy.LeafFacts
import dev.revokt.engine.policy.RootFacts
import org.openjdk.jmh.annotations.Benchmark
import org.openjdk.jmh.annotations.BenchmarkMode
import org.openjdk.jmh.annotations.Mode
import org.openjdk.jmh.annotations.OutputTimeUnit
import org.openjdk.jmh.annotations.Scope
import org.openjdk.jmh.annotations.State
import java.util.concurrent.TimeUnit

/**
 * What a condition costs for one certificate where it costs most (spec §4.1 "Unknown values"): 16,200 combinations, near
 * the limit of 16,384, with the root and both of the leaf's times unknown. The certificate's place is always known,
 * and its answers are all alike, so each of its 8,100 combinations is read.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.SampleTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public open class ConditionBenchmark {
    private val root = "0a".repeat(32)
    private val condition: DistrustCondition =
        DistrustCondition.compiled(
            "largest",
            mapOf(
                "root.spkiSha256" to setOf(root),
                "leaf.notBefore" to (1L..22L).map { it * STEP }.toSet(),
                "leaf.lifetimeSeconds" to (1L..22L).map { it * STEP }.toSet(),
            ),
        ) {
            val from = it.getValue("leaf.notBefore") as Long
            val life = it.getValue("leaf.lifetimeSeconds") as Long
            // No two neighbouring ranges answer alike, so none of them merge.
            val odd = (from + from / STEP + life + life / STEP) % 2 != 0L
            it["cert.isIssuer"] == true && odd xor (it["root.spkiSha256"] == root) xor (it["root.isSystem"] == true)
        }

    @Benchmark
    public fun largestTableUnknown(): Boolean =
        condition.distrusts(KeyFacts.UNKNOWN, isIssuer = false, LeafFacts.UNKNOWN, RootFacts.UNKNOWN) == Answer.NONE

    private companion object {
        const val STEP = 10L
    }
}
