# Benchmarks

The per-handshake benchmarks (#146): spec §2 goal 5 (B164) requires fresh evaluation, p95 under 1 ms with
the JIT warm and the signature memo populated; first contact with an honest chain performs at most depth + 1
signature verifications. The test plan also requires measurement on a physical ARM device. The benchmark uses
JMH through kotlinx-benchmark, in revokt-engine's
`jvmBenchmark` compilation (`revokt-engine/src/jvmBenchmark`), which sees the engine's internals and is never
published.

**Transition:** Until the B164 implementation lands, the runnable benchmark and report schema below still
include the legacy `pathCached` measurement. That measurement (and its `goal.met` field) is not evidence of
the revised goal 5; the implementation PR replaces it with fresh warm handshake evaluation.

## One command

```
./gradlew :revokt-engine:benchmarkBaseline
```

It counts the verifications of one call of each evaluation benchmark per chain and generation, failing when a first
contact needs more than depth + 1; runs every benchmark under JMH (5 warm-up and 5 measured iterations of 1 s, one
fork, sampled); and writes `revokt-engine/build/reports/benchmarks/baseline.json`. `-Prevokt.bench.args="..."` passes
arguments through: `--include <regex>` (JMH's benchmark filter), `--warmups`, `--iterations`, `--seconds`, `--forks`,
`--out <file>`. For example, a quick run of the query benchmark alone:
`-Prevokt.bench.args="--warmups 1 --iterations 1 --include .*QueryBenchmark.*"`.

`./gradlew check` builds the benchmarks (the `jvmBenchmarkBenchmarkJar` task) so they cannot rot, and runs none.
kotlinx-benchmark's own `./gradlew :revokt-engine:benchmark` also runs them, writing JMH's JSON report alone.

## What is measured

Inputs: the honest chains of the parser fixtures (`github.com`, `letsencrypt.org`, `www.google.com`,
`www.mozilla.org`, as each server presented them), the running JDK's default trust store as the anchor snapshot, the
default policy, the JCA verifier and the Kotlin engine, at 2026-11-01T00:00Z, inside every chain's validity. No PKIX
fallback: an honest chain never reaches it.

Two generation sizes:

- `compat`: the corpus's real compat full filter of 2026-10-17 (1.6 MB) and its real delta of 2026-10-21.
- `default`: synthetic at the default channel's size, a 6 MB full filter and 8 deltas of 242 KB (core-rationale.md
  §6.4), since no default filter is committed and the benchmarks fetch nothing (as `StoreLoadTimeTest`). Its full
  filter holds a block for each honest chain's issuer and covers their SCT logs, so their queries walk ribbon columns
  of the real size; the deltas cover the same logs only later, as a real delta does.

| Benchmark | What one call is |
|---|---|
| `firstContact` | `Evaluator.evaluate` of a chain the `Revokt` has never seen: a new verifier (no cached key) and an empty cross-call memo, built outside the measurement. The walk verifies every link. |
| `evaluate` | `Evaluator.evaluate` of a chain seen before: the walk's verifications are memo hits. `Evaluator.evaluate` has no path cache (spec §4): this is 0.2's uncached measurement. |
| `pathCached` | A trust manager's flow steps 2 and 3 (`Handshakes.evaluate`) with the chain's path cached and the verdict cache missing (a new policy epoch each call): the legacy cached p95, superseded by B164. Steps 7 and 8 and the verdict-cache put run in full. |
| `query` | `KotlinRevocationEngine.query` alone, each honest chain's query in turn. |
| `prepare` | `KotlinRevocationEngine.prepare` of the whole generation (spec §6.4's load). |

Verifications are calls into the injected verifier (spec §5.1 "Cost"). The unit test that holds the bound is the walker
fixtures' (v) and (v2) and `ReconstructWorldTest` (`verifications <= depth + 1` over 200 generated worlds); the baseline
also fails on a real chain over it.

## `perf/baseline.json`

The output is the schema the private `revokt-bench` repository's device job writes back to `perf/baseline.json` by PR
(CONTRIBUTING §6). Current legacy schema `revokt-bench/1` (pending the B164 benchmark migration):

| Field | Meaning |
|---|---|
| `schema` | `"revokt-bench/1"` |
| `revoktVersion`, `commit` | the build's `revokt.version`; `GITHUB_SHA` when set, else null |
| `recordedAt` | UTC, seconds |
| `platform` | `os`, `arch`, `vm`, `vmVendor`, `cpus`, and `anchors` (the trust store's size) |
| `jmh` | `version`, `mode` (`sample`), `warmupIterations`, `measurementIterations`, `iterationSeconds`, `forks` |
| `goal` | `pathCachedP95MaxMicros` (1000), `pathCachedP95WorstMicros` (the worst `pathCached` p95), `met` (null when `pathCached` did not run) |
| `handshakes[]` | per generation and chain: `depth` (the walked path's certificates less one), `pathStatus`, `crlite` (step 7's result), `accepted`, and `verifications` of one call of `firstContact`, `evaluate` and `pathCached` |
| `results[]` | per benchmark run: `benchmark`, `generation`, `chain` (null for `query` and `prepare`), `unit` (JMH's), `samples`, `p50`, `p95`, `p99`, and `verifications` for the evaluation benchmarks |

## Left for the device

JMH runs on HotSpot, so this task measures the JVM only. The physical ARM device run (test-plan.md, spec §6.4's API 28
device) belongs to the private `revokt-bench` repository, a maintainer task that #150 checks has reported before 0.2
closes, and does not exist yet. It needs an ART harness there (Jetpack Microbenchmark, say) over the same inputs and
benchmarks (`BenchWorld`, the chains and both generations), measuring the revised goal 5 and writing the
corresponding updated schema with `platform` naming the device, and
publishing it to `perf/baseline.json` by PR (GOVERNANCE.md: the file arrives with that first run).
