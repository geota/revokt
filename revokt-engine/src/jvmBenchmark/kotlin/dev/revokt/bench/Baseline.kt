// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.bench

import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.Verdict
import org.openjdk.jmh.results.RunResult
import org.openjdk.jmh.runner.Runner
import org.openjdk.jmh.runner.options.OptionsBuilder
import org.openjdk.jmh.runner.options.TimeValue
import org.openjdk.jmh.util.Version
import java.io.File
import java.time.Instant
import java.time.temporal.ChronoUnit

/**
 * The benchmarks' one command (#146, docs/dev/benchmarks.md): `./gradlew :revokt-engine:benchmarkBaseline` runs this.
 * It counts the verifications of one call of each evaluation benchmark per chain and generation (failing when a first
 * contact needs more than depth + 1, spec §2 goal 5), runs the JMH benchmarks, and writes both to one JSON file in
 * `perf/baseline.json`'s schema, which the private `revokt-bench` device job writes back by PR (CONTRIBUTING §6).
 *
 * Arguments, each `--name value`: `out` (the file), `include` (a JMH benchmark regex), `warmups` and `iterations`
 * (counts), `seconds` (per iteration), `forks`, `version` (revokt's).
 */
public fun main(args: Array<String>) {
    val options = args.toList().chunked(2).associate { (k, v) -> k.removePrefix("--") to v }
    val out = File(options["out"] ?: "build/reports/benchmarks/baseline.json")
    val run =
        JmhRun(
            include = options["include"] ?: "dev\\.revokt\\.bench\\..*Benchmark.*",
            warmups = options["warmups"]?.toInt() ?: JmhRun.WARMUPS,
            iterations = options["iterations"]?.toInt() ?: JmhRun.ITERATIONS,
            seconds = options["seconds"]?.toInt() ?: 1,
            forks = options["forks"]?.toInt() ?: 1,
        )
    val counts = countVerifications()
    val results = run.run()
    out.parentFile?.mkdirs()
    out.writeText(BaselineJson.write(options["version"] ?: "unknown", run, counts, results))
    println("benchmarkBaseline: wrote ${out.path}")
}

/** One evaluation benchmark's call, counted: [verifications] and the walked path's [depth] (spec §5.1 "Cost"). */
internal class Counted(
    val verifications: Int,
    val depth: Int?,
    val status: PathStatus,
    val crlite: String?,
    val accepted: Boolean,
)

/** `(benchmark, generation, chain)` to its counted call, for every evaluation benchmark. */
internal fun countVerifications(): Map<Triple<String, String, String>, Counted> {
    val counts = LinkedHashMap<Triple<String, String, String>, Counted>()
    for (generation in BenchGeneration.entries) {
        BenchWorld.of(generation.key).use { world ->
            for (host in BenchInputs.CHAINS) {
                val bytes = BenchInputs.chain(host)
                val request = BenchWorld.request(bytes)

                fun counted(call: () -> Verdict): Counted {
                    world.verifications.take()
                    world.lastDecision = null
                    val verdict = call()
                    val v = world.verifications.take()
                    val depth =
                        world.lastDecision
                            ?.detail
                            ?.reportedPathSha256s
                            ?.size
                            ?.minus(1)
                    return Counted(
                        v,
                        depth,
                        verdict.path.status,
                        verdict.crlite?.result?.name,
                        verdict.rejectingRule == null,
                    )
                }
                val first = counted { world.freshEvaluator().evaluate(request) }
                val firstDepth = checkNotNull(first.depth) { "$host: the first contact walked no path" }
                check(first.status == PathStatus.FOUND) { "$host over ${generation.key}: ${first.status}, not FOUND" }
                check(first.verifications <= firstDepth + 1) {
                    "$host over ${generation.key}: ${first.verifications} verifications at depth $firstDepth, " +
                        "over spec §2 goal 5's depth + 1"
                }
                counts[Triple("firstContact", generation.key, host)] = first
                world.evaluator.evaluate(request)
                counts[Triple("evaluate", generation.key, host)] = counted { world.evaluator.evaluate(request) }
                val certificates = BenchInputs.certificates(bytes)
                world.handshake(certificates)
                counts[Triple("warmHandshake", generation.key, host)] = counted { world.handshake(certificates) }
            }
        }
    }
    return counts
}

/** The JMH run's settings, and the run itself. */
internal class JmhRun(
    val include: String,
    val warmups: Int,
    val iterations: Int,
    val seconds: Int,
    val forks: Int,
) {
    fun run(): Collection<RunResult> =
        Runner(
            OptionsBuilder()
                .include(include)
                .warmupIterations(warmups)
                .warmupTime(TimeValue.seconds(seconds.toLong()))
                .measurementIterations(iterations)
                .measurementTime(TimeValue.seconds(seconds.toLong()))
                .forks(forks)
                .build(),
        ).run()

    companion object {
        const val WARMUPS = 5
        const val ITERATIONS = 5
    }
}

/** `perf/baseline.json`'s schema, `revokt-bench/2` (docs/dev/benchmarks.md). */
internal object BaselineJson {
    private const val GOAL_P95_MICROS = 1_000.0

    fun write(
        version: String,
        run: JmhRun,
        counts: Map<Triple<String, String, String>, Counted>,
        results: Collection<RunResult>,
    ): String {
        val rows =
            results
                .map { r -> row(r, counts) }
                .sortedWith(compareBy({ it.benchmark }, { it.generation.orEmpty() }, { it.chain.orEmpty() }))
        val warm = rows.filter { it.benchmark == "warmHandshake" }
        val runtime = Runtime.getRuntime()
        return buildString {
            append("{\n")
            append("  \"schema\": \"revokt-bench/2\",\n")
            append("  \"revoktVersion\": ${str(version)},\n")
            append("  \"commit\": ${str(System.getenv("GITHUB_SHA"))},\n")
            append("  \"recordedAt\": ${str(Instant.now().truncatedTo(ChronoUnit.SECONDS).toString())},\n")
            append("  \"platform\": {\n")
            append("    \"os\": ${str(prop("os.name") + " " + prop("os.version"))},\n")
            append("    \"arch\": ${str(prop("os.arch"))},\n")
            append("    \"vm\": ${str(prop("java.vm.name") + " " + prop("java.vm.version"))},\n")
            append("    \"vmVendor\": ${str(prop("java.vm.vendor"))},\n")
            append("    \"cpus\": ${runtime.availableProcessors()},\n")
            append("    \"anchors\": ${BenchInputs.platformAnchors().size}\n")
            append("  },\n")
            append("  \"jmh\": {\"version\": ${str(Version.getPlainVersion())}, ")
            append(
                "\"mode\": \"sample\", \"warmupIterations\": ${run.warmups}, \"measurementIterations\": ${run.iterations}, ",
            )
            append("\"iterationSeconds\": ${run.seconds}, \"forks\": ${run.forks}},\n")
            append("  \"goal\": {\"warmHandshakeP95MaxMicros\": ${num(GOAL_P95_MICROS)}, ")
            append("\"warmHandshakeP95WorstMicros\": ${warm.maxOfOrNull { it.p95 }?.let(::num)}, ")
            append("\"met\": ${if (warm.isEmpty()) null else warm.all { it.p95 < GOAL_P95_MICROS }}},\n")
            append("  \"handshakes\": [\n")
            append(
                counts.entries
                    .groupBy({ (key, _) -> key.second to key.third }, { (key, c) -> key.first to c })
                    .entries
                    .joinToString(",\n") { (key, calls) -> "    " + handshake(key.first, key.second, calls.toMap()) },
            )
            append("\n  ],\n")
            append("  \"results\": [\n")
            append(rows.joinToString(",\n") { "    " + it.json() })
            append("\n  ]\n}\n")
        }
    }

    /**
     * One honest chain over one generation: its walked depth and outcome on first contact, and the verifications of one
     * call of each evaluation benchmark.
     */
    private fun handshake(
        generation: String,
        chain: String,
        calls: Map<String, Counted>,
    ): String {
        val first = calls.getValue("firstContact")
        return buildString {
            append("{\"generation\": ${str(generation)}, \"chain\": ${str(chain)}, \"depth\": ${first.depth}, ")
            append("\"pathStatus\": ${str(first.status.name)}, \"crlite\": ${str(first.crlite)}, ")
            append("\"accepted\": ${first.accepted}, \"verifications\": {")
            append(calls.entries.joinToString(", ") { (name, c) -> "${str(name)}: ${c.verifications}" })
            append("}}")
        }
    }

    private class Row(
        val benchmark: String,
        val generation: String?,
        val chain: String?,
        val unit: String,
        val samples: Long,
        val p50: Double,
        val p95: Double,
        val p99: Double,
        val counted: Counted?,
    ) {
        fun json(): String =
            buildString {
                append(
                    "{\"benchmark\": ${str(benchmark)}, \"generation\": ${str(generation)}, \"chain\": ${str(chain)}, ",
                )
                append("\"unit\": ${str(unit)}, \"samples\": $samples, ")
                append("\"p50\": ${num(p50)}, \"p95\": ${num(p95)}, \"p99\": ${num(p99)}")
                counted?.let { append(", \"verifications\": ${it.verifications}") }
                append("}")
            }
    }

    private fun row(
        r: RunResult,
        counts: Map<Triple<String, String, String>, Counted>,
    ): Row {
        val params = r.params
        val name = params.benchmark.substringAfterLast('.')
        val generation = params.paramsKeys.takeIf { "generation" in it }?.let { params.getParam("generation") }
        val chain = params.paramsKeys.takeIf { "chain" in it }?.let { params.getParam("chain") }
        val stats = r.primaryResult.getStatistics()
        return Row(
            benchmark = name,
            generation = generation,
            chain = chain,
            unit = r.primaryResult.scoreUnit,
            samples = stats.n,
            p50 = stats.getPercentile(50.0),
            p95 = stats.getPercentile(95.0),
            p99 = stats.getPercentile(99.0),
            counted = if (generation == null || chain == null) null else counts[Triple(name, generation, chain)],
        )
    }

    private fun prop(name: String): String = System.getProperty(name).orEmpty()

    private fun num(d: Double): String = "%.3f".format(java.util.Locale.ROOT, d)

    private fun str(s: String?): String =
        if (s == null) {
            "null"
        } else {
            "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
        }
}
