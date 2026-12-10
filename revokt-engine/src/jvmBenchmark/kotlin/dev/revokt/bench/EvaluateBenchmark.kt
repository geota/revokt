// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.bench

import dev.revokt.EvaluationRequest
import dev.revokt.PathStatus
import dev.revokt.RevoktEvaluator
import dev.revokt.RevoktInternalApi
import dev.revokt.Verdict
import org.openjdk.jmh.annotations.Benchmark
import org.openjdk.jmh.annotations.BenchmarkMode
import org.openjdk.jmh.annotations.Level
import org.openjdk.jmh.annotations.Mode
import org.openjdk.jmh.annotations.OutputTimeUnit
import org.openjdk.jmh.annotations.Param
import org.openjdk.jmh.annotations.Scope
import org.openjdk.jmh.annotations.Setup
import org.openjdk.jmh.annotations.State
import org.openjdk.jmh.annotations.TearDown
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit

/**
 * `Evaluator.evaluate` and a trust manager's handshake per honest handshake (#146; spec §2 goal 5), over each honest
 * chain and each generation size, with the JIT warm. Sampled, so the report has p50, p95 and p99; the verifications per
 * call are the baseline's (`Baseline.kt`), counted on one call of each.
 *
 * - [FirstContactBenchmark.firstContact]: `Evaluator.evaluate` of a chain the `Revokt` has never seen (a new verifier
 *   and an empty cross-call memo for each call, built outside the measurement): the walk verifies every link, at most
 *   depth + 1.
 * - [evaluate]: `Evaluator.evaluate` of a chain seen before: the walk's verifications are cross-call memo hits. It has
 *   signature memo hits only.
 * - [warmHandshake]: the trust manager flow with the signature memo populated (goal 5).
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.SampleTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public open class EvaluateBenchmark {
    @Param("compat", "default")
    public var generation: String = ""

    @Param("github.com", "letsencrypt.org", "www.google.com", "www.mozilla.org")
    public var chain: String = ""

    private lateinit var world: BenchWorld
    private lateinit var request: EvaluationRequest
    private lateinit var certificates: Array<X509Certificate>

    @Setup(Level.Trial)
    public fun setUp() {
        world = BenchWorld.of(generation)
        val bytes = BenchInputs.chain(chain)
        request = BenchWorld.request(bytes)
        certificates = BenchInputs.certificates(bytes)
        val verdict = world.evaluator.evaluate(request)
        check(verdict.path.status == PathStatus.FOUND) { "$chain is not honest here: $verdict" }
        world.handshake(certificates)
        world.handshake(certificates)
    }

    @TearDown(Level.Trial)
    public fun tearDown() {
        world.close()
    }

    @Benchmark
    public fun evaluate(): Verdict = world.evaluator.evaluate(request)

    @Benchmark
    public fun warmHandshake(): Verdict = world.handshake(certificates)
}

/** [EvaluateBenchmark]'s first contact, alone in its class for its per-call setup. */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.SampleTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public open class FirstContactBenchmark {
    @Param("compat", "default")
    public var generation: String = ""

    @Param("github.com", "letsencrypt.org", "www.google.com", "www.mozilla.org")
    public var chain: String = ""

    private lateinit var world: BenchWorld
    private lateinit var request: EvaluationRequest
    private lateinit var cold: RevoktEvaluator

    @Setup(Level.Trial)
    public fun setUp() {
        world = BenchWorld.of(generation)
        request = BenchWorld.request(BenchInputs.chain(chain))
        val verdict = world.freshEvaluator().evaluate(request)
        check(verdict.path.status == PathStatus.FOUND) { "$chain is not honest here: $verdict" }
    }

    /** A new verifier and an empty memo before each call: first contact every time. */
    @Setup(Level.Invocation)
    public fun coldEvaluator() {
        cold = world.freshEvaluator()
    }

    @TearDown(Level.Trial)
    public fun tearDown() {
        world.close()
    }

    @Benchmark
    public fun firstContact(): Verdict = cold.evaluate(request)
}
