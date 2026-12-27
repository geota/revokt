// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.bench

import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.GenerationFiles
import dev.revokt.KotlinRevocationEngine
import dev.revokt.RevoktInternalApi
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
import java.util.concurrent.TimeUnit

/**
 * A prepared generation's `query` alone (#146): decision step 7's query for each honest chain, in turn, over each
 * generation size, so its share of an evaluation is visible. Sampled in nanoseconds.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.SampleTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
public open class QueryBenchmark {
    @Param("compat", "default")
    public var generation: String = ""

    private lateinit var world: BenchWorld
    private lateinit var queries: Array<CrliteQuery>
    private var next = 0

    @Setup(Level.Trial)
    public fun setUp() {
        world = BenchWorld.of(generation)
        queries = BenchWorld.honestQueries(world.indexed).values.toTypedArray()
    }

    @TearDown(Level.Trial)
    public fun tearDown() {
        world.close()
    }

    @Benchmark
    public fun query(): CrliteQueryResult {
        val q = queries[next]
        next = (next + 1) % queries.size
        return world.prepared.query(q)
    }
}

/**
 * `KotlinRevocationEngine.prepare` (#146; spec §6.4's load-time table): the decode of a whole generation, a full filter
 * and its deltas, as `start()` and every install run it. Sampled in milliseconds.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.SampleTime)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
public open class PrepareBenchmark {
    @Param("compat", "default")
    public var generation: String = ""

    private val engine = KotlinRevocationEngine()
    private lateinit var files: GenerationFiles

    @Setup(Level.Trial)
    public fun setUp() {
        val indexed = BenchInputs.indexed(BenchInputs.platformAnchors())
        files = BenchGeneration.valueOf(generation.uppercase()).files(BenchWorld.honestQueries(indexed).values)
    }

    @TearDown(Level.Trial)
    public fun tearDown() {
        engine.close()
    }

    @Benchmark
    public fun prepare(): String = engine.prepare(files).also { it.close() }.generationId
}
