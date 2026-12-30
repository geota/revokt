// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
package dev.revokt.consumer

import dev.revokt.CompiledExemption
import dev.revokt.Dataset
import dev.revokt.DistrustCondition
import dev.revokt.Enforcement
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.SeedSource
import dev.revokt.Staleness
import dev.revokt.VerifyResult
import dev.revokt.cel.RevoktCel
import dev.revokt.jsse.JdkHttpFetcher
import dev.revokt.jsse.Revokt
import dev.revokt.jsse.initialDataWait
import dev.revokt.of
import dev.revokt.okhttp.OkHttpFetcher
import dev.revokt.fireStaleAfter
import dev.revokt.signedSourceFailingAfter
import dev.revokt.testing.CertId
import dev.revokt.testing.ChainGenerator
import dev.revokt.testing.KeyId
import dev.revokt.testing.RecordedFixtures
import dev.revokt.testing.ReferenceWalker
import dev.revokt.testing.SymVerifier
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.OkHttpClient
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds

/** A Kotlin consumer resolves the KMP root artifact and sees the public surface without opt-ins (spec §3.1 item 4). */
fun main() {
    check(RevoktLimits.MAX_CHANGESET_RECORDS == 1_024) { "MAX_CHANGESET_RECORDS is not 1,024" }
    check(Outcome.entries.size == 2) { "Outcome is not the closed two-value enum" }
    testKit()
    fetchers()
    distrustCondition()
    facade()
    println("kotlin-consumer: ok")
}

/** revokt-testing (spec §3): all of it but `FakeRevokt.builder()` is `@RevoktTestingApi`, so a consumer opts in. */
@OptIn(RevoktTestingApi::class)
private fun testKit() {
    val tbs = byteArrayOf(1)
    val spki = byteArrayOf(2)
    val verifier = SymVerifier(setOf(CertId.of(tbs) to KeyId.of(spki)), emptySet())
    check(verifier.verify(byteArrayOf(), spki, tbs, byteArrayOf()) == VerifyResult.VERIFIED) { "SymVerifier link" }
    check(ReferenceWalker(emptyList(), verifier).walk(emptyList()).isEmpty()) { "an empty chain has no keys" }
    val row = RecordedFixtures.row("a").single()
    check(row.walk.startsWith("Found(") && row.pathStatus == PathStatus.FOUND) { "recorded row (a): ${row.walk}" }
    generatedWorld()
}

/** A fetcher chosen by a condition: Kotlin infers a type revokt's fetchers share, which must need no opt-in. */
private fun fetchers() {
    val chosen = if (RevoktLimits.MAX_FILTER_BYTES > 0) OkHttpFetcher(OkHttpClient()) else JdkHttpFetcher()
    Revokt {
        sources { seed(SeedSource.none()) }
        http = chosen
    }.close()
    val both = listOf(OkHttpFetcher(OkHttpClient()), JdkHttpFetcher())
    check(both.size == 2) { "two fetchers in one list" }
}

/** revokt-cel (spec §4.1, §4.3): the compiler brings CEL at run time, and what it makes needs none to be read. */
private fun distrustCondition() {
    val condition = RevoktCel.compileDistrustCondition("""cert.isIssuer && cert.key == "EC_P256"""")
    check(DistrustCondition.parse(condition.toJson()) == condition) { "the compiled condition does not round trip" }
    val exemption = RevoktCel.compileExemption("""dnsWithin(host.dns, "corp.example")""")
    check(CompiledExemption.parse(exemption.toJson()) == exemption) { "the compiled exemption does not round trip" }
}

/** The §9.1 generator (spec testing.md). */
@OptIn(RevoktTestingApi::class)
private fun generatedWorld() {
    val world = ChainGenerator.generate(seed = 1)
    val keys = ReferenceWalker(world.anchors, world.verifier()).walk(world.presented)
    check(keys == setOf(world.honestKey)) { "the reference walker misses the honest key: $keys" }
}

/**
 * The `@JvmSynthetic` sugar Java cannot see (spec §4): the `Revokt { }` block with its `sources { }` and
 * `limits { }` blocks and assignment-style `var`s, `initialDataWait` and the policy's `kotlin.time.Duration` overloads, the
 * `suspend` `awaitReady()`, `sync()` and `resetStoredData()`, and `state` collected as a flow.
 */
private fun facade() {
    val policy =
        RevoktPolicy.STRICT
            .newBuilder()
            .requiredDatasets(emptySet())
            .staleness(Dataset.CRLITE, Staleness.of(3.days, 10.days))
            .fireStaleAfter(Dataset.CRLITE, 7.days)
            .signedSourceFailingAfter(2.days)
            .build()
    val staleness = policy.staleness(Dataset.CRLITE)
    check(staleness == Staleness.ofMillis(3.days.inWholeMilliseconds, 7.days.inWholeMilliseconds)) {
        "the kotlin.time overloads did not take: $staleness"
    }
    val revokt =
        Revokt {
            sources { seed(SeedSource.none()) }
            this.policy = policy
            enforcement = Enforcement.OBSERVE
            initialDataWait(1.seconds)
            limits { maxTrustManagers = 4 }
        }
    check(revokt.state.value.lifecycle == RevoktLifecycle.CREATED) { "state before start(): ${revokt.state.value}" }
    runBlocking {
        withTimeout(60.seconds) {
            revokt.use {
                it.start()
                it.awaitReady()
                it.trustManager.awaitReady()
                val started = it.state.first { s -> s.lifecycle == RevoktLifecycle.STARTED && s.ready }
                check(started.enforcement == Enforcement.OBSERVE) { "state enforcement: $started" }
                val result = it.sync()
                it.state.first { s -> s.lastSync != null }
                check(result.outcome == it.state.value.lastSync?.outcome) { "sync() and state disagree: $result" }
                it.resetStoredData()
            }
            check(revokt.state.first { it.lifecycle == RevoktLifecycle.CLOSED }.lifecycle == RevoktLifecycle.CLOSED)
        }
    }
}
