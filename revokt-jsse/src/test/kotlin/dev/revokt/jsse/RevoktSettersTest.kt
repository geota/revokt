// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.Outcome
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.Rule
import dev.revokt.Severity
import dev.revokt.WarningCode
import dev.revokt.jsse.fetch.TestPki
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * `revokt.enforcement` and `revokt.policy` replaced at runtime (spec §4 `enforcement`, `policy`, V `NO_DATA_AT_FLIP`,
 * "Under `Enforcement.OFF`"; §5.1 flow step 2, the policy pair): the `RevoktSettersTest` row of `test-plan.md`. The
 * refused flip after the start task found the sole seed unreadable is the trust-manager invariants row
 * (`RevoktTrustManagerTest`).
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktSettersTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun closeAll() {
        opened.forEach { it.close() }
    }

    /** The platform trust under test: the recording delegate, whose anchors are the test CA. */
    private class TestTrust : PlatformTrust {
        private val delegate: X509TrustManager = TestPki.recordingTrustManager()
        private val fallback = PkixPathBuilderFallback()

        override fun defaultDelegate(): X509TrustManager = delegate

        override fun requiresExtendedDelegate(): Boolean = true

        override fun verifiedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate>? = null

        override fun cleanedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate> = chain.toList()

        override fun isSameTrustConfiguration(
            delegate: X509TrustManager,
            hostname1: String?,
            hostname2: String?,
        ): Boolean = true

        override fun pathBuilder(): PathBuilderFallback = fallback

        override fun anchors(delegate: X509TrustManager): List<X509Certificate> = listOf(TestPki.ca)
    }

    /** No required dataset, so no `NO_DATA` (no revokt-jsse test installs data). */
    private val noneRequired: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    private val chain: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate, TestPki.ca)

    /** Every event, delivered on the handshake thread. */
    private val events: MutableList<RevoktEvent> = Collections.synchronizedList(ArrayList())

    private fun builder(enforcement: Enforcement = Enforcement.OBSERVE): Revokt.Builder =
        bare().enforcement(enforcement).also {
            it.platformTrust = TestTrust()
            it.revocationEngine(StubEngine())
        }

    private fun Revokt.Builder.open(): Revokt =
        build().also {
            opened += it
            it.addListener(
                object : RevoktListener {
                    override fun onVerdict(event: RevoktEvent) {
                        events += event
                    }
                },
            ) { task -> task.run() }
        }

    private fun Revokt.check() = trustManager.checkServerTrusted(chain, "UNKNOWN")

    /** The first published state [predicate] accepts, waited for within a bound. */
    private fun Revokt.awaitState(predicate: (RevoktState) -> Boolean): RevoktState =
        runBlocking { withTimeout(10_000) { state.first(predicate) } }

    /** A seed whose load on the loader waits for [held], then is unreadable (a header-only archive). */
    private fun heldSeed(held: CountDownLatch): ScriptedSeed =
        ScriptedSeed({ headerSeed() }) {
            if (Thread.currentThread().name.startsWith("revokt-loader")) held.await(30, TimeUnit.SECONDS)
        }

    @Test
    fun `RevoktSettersTest a flip to ENFORCE while pending is accepted`() {
        val held = CountDownLatch(1)
        val revokt = builder().seed(heldSeed(held).source).initialDataWaitMillis(0).open()
        try {
            revokt.start()
            val pending =
                revokt.state.value.dataStates.values
                    .single()
            assertTrue(pending.pending, "the start task holds the seed")
            assertEquals(null, pending.generationId)
            assertTrue(revokt.validate(Enforcement.ENFORCE).none { it.code == DiagnosticCode.NO_DATA_AT_FLIP })
            revokt.enforcement = Enforcement.ENFORCE
            assertEquals(Enforcement.ENFORCE, revokt.enforcement)
            assertEquals(Enforcement.ENFORCE, revokt.state.value.enforcement, "the setter publishes state")
        } finally {
            held.countDown()
        }
        // The start task then finds the seed unreadable: NO_DATA, which validate() could not see at the flip.
        val after = revokt.awaitState { s -> s.dataStates.values.none { it.pending } }
        assertTrue(after.warnings.any { it.code == WarningCode.SEED_UNREADABLE }, "${after.warnings}")
        assertFalse(after.ready)
        val flip = revokt.validate(Enforcement.ENFORCE).filter { it.code == DiagnosticCode.NO_DATA_AT_FLIP }
        assertEquals(listOf(Severity.ERROR), flip.map { it.severity }, "the flip would be refused now")
    }

    @Test
    fun `RevoktSettersTest a policy change emptying requiredDatasets makes ready true and completes awaitReady()`() {
        val revokt = builder().seed(ScriptedSeed({ headerSeed() }).source).open()
        revokt.start()
        // A header-only seed installs nothing: DEFAULT requires CRLITE, so not ready.
        val before = revokt.awaitState { s -> s.dataStates.values.none { it.pending } }
        assertFalse(before.ready)
        val waiting = revokt.readyFuture()
        val suspended = CompletableFuture.supplyAsync { runBlocking { withTimeout(10_000) { revokt.awaitReady() } } }
        assertFalse(waiting.isDone)
        revokt.policy = noneRequired
        assertSame(noneRequired, revokt.policy)
        assertTrue(revokt.state.value.ready, "recomputed and published by the setter")
        // awaitReady() must not hang after a change that empties requiredDatasets (spec §4 `policy`).
        assertNull(waiting.get(10, TimeUnit.SECONDS))
        suspended.get(10, TimeUnit.SECONDS)
        // NO_REQUIRED_DATASETS, a function of the pair, is copied in by the setter and leaves with a pair without it.
        assertTrue(
            revokt.state.value.diagnostics
                .any { it.code == DiagnosticCode.NO_REQUIRED_DATASETS },
        )
        revokt.policy = RevoktPolicy.DEFAULT
        assertFalse(revokt.state.value.ready)
        assertTrue(
            revokt.state.value.diagnostics
                .none { it.code == DiagnosticCode.NO_REQUIRED_DATASETS },
        )
    }

    @Test
    fun `RevoktSettersTest the next event's policyEpoch advances after a setter call, and the new policy applies`() {
        val revokt = builder(Enforcement.ENFORCE).policy(noneRequired).open()
        revokt.start()
        revokt.check()
        assertEquals(0, events.last().policyEpoch)
        assertEquals(0, revokt.policyEpoch)
        // STRICT requires CRLITE: with no data, NO_DATA. Under OBSERVE, so the flip validates and nothing throws.
        revokt.enforcement = Enforcement.OBSERVE
        assertEquals(0, revokt.policyEpoch, "the enforcement setter publishes no policy")
        revokt.policy = RevoktPolicy.STRICT
        assertEquals(1, revokt.policyEpoch)
        revokt.check()
        val event = events.last()
        assertEquals(1, event.policyEpoch)
        assertEquals(Enforcement.OBSERVE, event.enforcement, "the enforcement setter took effect at this handshake")
        assertEquals(Rule.NO_DATA, event.verdict.rejectingRule, "the new policy applies at the next handshake")
        assertEquals(1, revokt.counters().wouldRejects.getValue(Rule.NO_DATA))
        revokt.policy = RevoktPolicy.STRICT
        assertEquals(2, revokt.policyEpoch, "the same policy again is a new epoch")
        revokt.check()
        assertEquals(2, events.last().policyEpoch)
    }

    @Test
    fun `RevoktSettersTest either setter in CREATED and in CLOSED succeeds`() {
        val revokt = builder().open()
        // The policy first: DEFAULT under ENFORCE with no seed is an ERROR (NO_DATA_REJECTS_WITHOUT_LOCAL_DATA).
        revokt.policy = noneRequired
        revokt.enforcement = Enforcement.ENFORCE
        assertEquals(Enforcement.ENFORCE, revokt.enforcement)
        assertEquals(RevoktLifecycle.CREATED, revokt.state.value.lifecycle)
        assertEquals(Enforcement.ENFORCE, revokt.state.value.enforcement, "published in CREATED too")
        assertEquals(1, revokt.policyEpoch)
        // start() runs with the pair the setters published.
        revokt.start()
        assertEquals(Enforcement.ENFORCE, revokt.state.value.enforcement)
        assertTrue(revokt.state.value.ready, "the setter's policy requires nothing")
        revokt.check()
        assertEquals(Enforcement.ENFORCE, events.last().enforcement)
        assertEquals(1, events.last().policyEpoch)
        revokt.close()
        revokt.enforcement = Enforcement.OFF
        revokt.policy = RevoktPolicy.STRICT
        assertEquals(Enforcement.OFF, revokt.enforcement)
        assertSame(RevoktPolicy.STRICT, revokt.policy)
        assertEquals(2, revokt.policyEpoch)
        val closed = revokt.state.value
        assertEquals(RevoktLifecycle.CLOSED, closed.lifecycle)
        assertEquals(Enforcement.OFF, closed.enforcement)
        assertEquals(emptyList(), closed.diagnostics, "no diagnostics outside STARTED")
    }

    @Test
    fun `a setter call whose pair has an ERROR throws with validate's messages and changes nothing`() {
        // No seed: STRICT under ENFORCE is NO_DATA_REJECTS_WITHOUT_LOCAL_DATA, an ERROR.
        val revokt = builder(Enforcement.ENFORCE).policy(noneRequired).open()
        revokt.start()
        val stateBefore = revokt.state.value
        val e = assertFailsWith<IllegalStateException> { revokt.policy = RevoktPolicy.STRICT }
        assertTrue(DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA.name in e.message.orEmpty(), e.message)
        val viaValidate =
            assertFailsWith<IllegalStateException> { strictUnderEnforce().validateOrThrow(Enforcement.ENFORCE) }
        assertEquals(viaValidate.message, e.message, "the same message as validateOrThrow")
        assertSame(noneRequired, revokt.policy)
        assertEquals(0, revokt.policyEpoch, "a refused call publishes no pair")
        assertSame(stateBefore, revokt.state.value, "nothing published")
        // The enforcement setter validates the (new enforcement, current policy) pair the same way.
        revokt.enforcement = Enforcement.OBSERVE
        revokt.policy = RevoktPolicy.STRICT
        assertFailsWith<IllegalStateException> { revokt.enforcement = Enforcement.ENFORCE }
        assertEquals(Enforcement.OBSERVE, revokt.enforcement)
        // Under OFF every V diagnostic is a WARNING: the switch to OFF always succeeds.
        revokt.enforcement = Enforcement.OFF
        assertEquals(Enforcement.OFF, revokt.enforcement)
        assertTrue(revokt.validate(Enforcement.OFF).none { it.severity == Severity.ERROR })
    }

    @Test
    fun `under OFF and OBSERVE a flip check is never an ERROR, and a policy that allows NO_DATA passes it`() {
        val revokt = builder().seed(ScriptedSeed({ headerSeed() }).source).open()
        revokt.start()
        revokt.awaitState { s -> s.dataStates.values.none { it.pending } }
        val codes = { e: Enforcement -> revokt.validate(e).map { it.code } }
        assertTrue(DiagnosticCode.NO_DATA_AT_FLIP in codes(Enforcement.ENFORCE))
        assertTrue(DiagnosticCode.NO_DATA_AT_FLIP !in codes(Enforcement.OBSERVE))
        assertTrue(DiagnosticCode.NO_DATA_AT_FLIP !in codes(Enforcement.OFF))
        revokt.enforcement = Enforcement.OFF
        revokt.enforcement = Enforcement.OBSERVE
        // The policy setter checks against the current enforcement: OBSERVE, so STRICT is accepted.
        revokt.policy = RevoktPolicy.STRICT
        val allowsNoData =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NO_DATA, Outcome.ALLOW)
                .build()
        revokt.policy = allowsNoData
        revokt.enforcement = Enforcement.ENFORCE
        assertEquals(Enforcement.ENFORCE, revokt.enforcement)
        // Now under ENFORCE, a policy that rejects NO_DATA again is refused at the policy setter.
        val e = assertFailsWith<IllegalStateException> { revokt.policy = RevoktPolicy.DEFAULT }
        assertTrue(DiagnosticCode.NO_DATA_AT_FLIP.name in e.message.orEmpty(), e.message)
        assertSame(allowsNoData, revokt.policy)
    }

    @Test
    fun `concurrent setter calls each publish their own policy epoch`() {
        val revokt = builder().open()
        val calls = 5_000
        val ready = CyclicBarrier(3)
        val threads =
            listOf(
                thread {
                    ready.await()
                    repeat(calls) { revokt.policy = noneRequired }
                },
                thread {
                    ready.await()
                    repeat(calls) { revokt.policy = RevoktPolicy.DEFAULT }
                },
                thread {
                    ready.await()
                    repeat(calls) { revokt.shadowPolicy = null }
                },
            )
        threads.forEach { it.join() }
        assertEquals(2L * calls, revokt.policyEpoch)
    }

    @Test
    fun `RevoktSettersTest under pkixFallback(false) a policy allowing NO_ISSUER is refused under any enforcement`() {
        val rejectsNoIssuer =
            noneRequired
                .newBuilder()
                .rule(Rule.NO_ISSUER, Outcome.REJECT)
                .build()
        val revokt = builder().policy(rejectsNoIssuer).pkixFallback(false).open()
        // In CREATED, then in STARTED under each enforcement: build()'s R check, as IllegalStateException.
        val refuse = {
            val e = assertFailsWith<IllegalStateException> { revokt.policy = noneRequired }
            assertTrue("pkixFallback(false)" in e.message.orEmpty(), e.message)
            assertSame(rejectsNoIssuer, revokt.policy, "the policy unchanged")
            assertEquals(0, revokt.policyEpoch, "no pair published")
        }
        refuse()
        revokt.start()
        for (enforcement in Enforcement.entries) {
            revokt.enforcement = enforcement
            refuse()
        }
        // A policy that still rejects NO_ISSUER is accepted.
        revokt.policy = rejectsNoIssuer
        assertEquals(1, revokt.policyEpoch)
    }

    /** A fetcher whose requests wait for [release], counting down [entered] first, then answer 503. */
    private class HeldFeed : HttpFetcher {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)

        override fun fetch(request: FetchRequest): FetchResponse {
            entered.countDown()
            release.await(30, TimeUnit.SECONDS)
            return FetchResponse
                .Builder()
                .status(503)
                .body(ByteArray(0))
                .build()
        }
    }

    /** A timer that never fires a scheduled sync. */
    private val never = PollTimer { _, _, _ -> null }

    @Test
    fun `a flip while pending is accepted even beside SEED_UNREADABLE, and refused once the start task ends`() {
        // An absent seed is SEED_UNREADABLE at start(); the first sync, held, keeps the dataset pending.
        val feed = HeldFeed()
        val revokt =
            builder()
                .seed(ScriptedSeed({ null }).source)
                .remoteSettings(remoteSettings())
                .http(feed)
                .initialDataWaitMillis(0)
                .also { it.pollTimer = never }
                .open()
        try {
            revokt.start()
            assertTrue(feed.entered.await(10, TimeUnit.SECONDS))
            val state = revokt.state.value
            assertTrue(state.warnings.any { it.code == WarningCode.SEED_UNREADABLE }, "${state.warnings}")
            // The fetching source configures ONECRL and INTERMEDIATES beside CRLITE (onecrl.md §2, spec §7.4): all
            // pending.
            assertEquals(
                setOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES, Dataset.CT_LOGS),
                state.dataStates.keys,
            )
            assertTrue(state.dataStates.values.all { it.pending }, "${state.dataStates}")
            revokt.enforcement = Enforcement.ENFORCE
            assertEquals(Enforcement.ENFORCE, revokt.enforcement)
            revokt.enforcement = Enforcement.OBSERVE
        } finally {
            feed.release.countDown()
        }
        revokt.awaitState { s -> s.dataStates.values.none { it.pending } }
        val e = assertFailsWith<IllegalStateException> { revokt.enforcement = Enforcement.ENFORCE }
        assertTrue(DiagnosticCode.NO_DATA_AT_FLIP.name in e.message.orEmpty(), e.message)
    }

    @Test
    fun `a dataset with no data and no unreadable local source is not NO_DATA_AT_FLIP`() {
        // No seed, a fetching source whose first sync fails: no data, no SEED_UNREADABLE or STORE_UNREADABLE.
        val feed = HeldFeed().also { it.release.countDown() }
        val revokt =
            builder()
                .remoteSettings(remoteSettings())
                .http(feed)
                .also { it.pollTimer = never }
                .open()
        revokt.start()
        val state = revokt.awaitState { s -> s.dataStates.values.none { it.pending } }
        // The fetching source configures ONECRL and INTERMEDIATES beside CRLITE (onecrl.md §2, spec §7.4): none has
        // data.
        assertEquals(
            setOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES, Dataset.CT_LOGS),
            state.dataStates.keys,
        )
        assertTrue(state.dataStates.values.all { it.generationId == null }, "${state.dataStates}")
        assertTrue(
            state.warnings.none {
                it.code == WarningCode.SEED_UNREADABLE ||
                    it.code == WarningCode.STORE_UNREADABLE
            },
        )
        val codes = revokt.validate(Enforcement.ENFORCE).map { it.code }
        assertTrue(DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA in codes, "$codes")
        assertTrue(DiagnosticCode.NO_DATA_AT_FLIP !in codes, "$codes")
    }

    @Test
    fun `racing enforcement and policy setters never publish a pair that has an ERROR`() {
        // No seed: (ENFORCE, noneRequired) and (OBSERVE, DEFAULT) each validate; (ENFORCE, DEFAULT) does not.
        val revokt = builder().policy(noneRequired).open()
        val rounds = 2_000
        val barrier = CyclicBarrier(2)
        val bad = AtomicInteger()
        val racers =
            listOf<() -> Unit>(
                { runCatching { revokt.enforcement = Enforcement.ENFORCE } },
                { runCatching { revokt.policy = RevoktPolicy.DEFAULT } },
            ).mapIndexed { i, set ->
                thread {
                    repeat(rounds) {
                        barrier.await()
                        set()
                        barrier.await()
                        if (i == 0) {
                            val pair = revokt.validate(revokt.enforcement)
                            if (pair.any { it.severity == Severity.ERROR }) bad.incrementAndGet()
                            revokt.enforcement = Enforcement.OBSERVE
                            revokt.policy = noneRequired
                        }
                        barrier.await()
                    }
                }
            }
        racers.forEach { it.join() }
        assertEquals(0, bad.get(), "a published (enforcement, policy) pair with an ERROR")
    }

    @Test
    fun `a handshake's event never carries an (enforcement, policyEpoch) pair that was never published`() {
        // Two policy calls per enforcement flip: (OBSERVE, 0), (OBSERVE, 1), (OBSERVE, 2), (ENFORCE, 2), (ENFORCE, 3),
        // (ENFORCE, 4), (OBSERVE, 4), ... so (OBSERVE, 3) or (ENFORCE, 1), say, is never published: a handshake that read
        // the enforcement and the policy pair apart, across two setter calls, would carry one.
        val revokt = builder().policy(noneRequired).open()
        revokt.start()
        val published = Collections.newSetFromMap(ConcurrentHashMap<Pair<Enforcement, Long>, Boolean>())
        published += Enforcement.OBSERVE to 0L
        val stop = AtomicBoolean()
        val setter =
            thread {
                var epoch = 0L
                var enforcement = Enforcement.OBSERVE
                repeat(3_000) {
                    repeat(2) {
                        published += enforcement to ++epoch
                        revokt.policy = noneRequired
                    }
                    enforcement = if (enforcement == Enforcement.OBSERVE) Enforcement.ENFORCE else Enforcement.OBSERVE
                    published += enforcement to epoch
                    revokt.enforcement = enforcement
                }
                stop.set(true)
            }
        val handshakes =
            thread {
                while (!stop.get()) revokt.check()
            }
        setter.join()
        handshakes.join()
        val seen = synchronized(events) { events.map { it.enforcement to it.policyEpoch } }
        assertTrue(seen.size > 1, "handshakes ran beside the setters")
        val torn = seen.filterNot { it in published }
        assertEquals(emptyList(), torn, "pairs no setter published, of ${seen.size} events")
    }

    @Test
    fun `a setter call during start() that changes the sole-seed decision makes start() throw, and it stays CREATED`() {
        // OBSERVE: start() decides no synchronous seed load; ENFORCE, set from another thread while start() reads the
        // seed header, would need one.
        lateinit var revokt: Revokt
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (!Thread.currentThread().name.startsWith("revokt-loader")) {
                    thread { revokt.enforcement = Enforcement.ENFORCE }.join()
                }
            }
        revokt = builder().seed(seed.source).open()
        val e = assertFailsWith<IllegalStateException> { revokt.start() }
        assertTrue("changed during start()" in e.message.orEmpty(), e.message)
        assertEquals(RevoktLifecycle.CREATED, revokt.state.value.lifecycle)
        assertEquals(Enforcement.ENFORCE, revokt.enforcement, "the setter's pair stands")
        // A setter call that leaves the decision alone does not: OBSERVE again, then a policy change during start().
        revokt.enforcement = Enforcement.OBSERVE
        lateinit var other: Revokt
        val keeps =
            ScriptedSeed({ headerSeed() }) {
                if (!Thread.currentThread().name.startsWith("revokt-loader")) {
                    thread { other.policy = RevoktPolicy.STRICT }.join()
                }
            }
        other = builder().seed(keeps.source).open()
        other.start()
        assertEquals(RevoktLifecycle.STARTED, other.state.value.lifecycle)
        assertSame(RevoktPolicy.STRICT, other.policy)
    }

    @Test
    fun `a setter called on start()'s own thread throws IllegalStateException`() {
        val thrown = Collections.synchronizedList(ArrayList<Throwable>())
        lateinit var revokt: Revokt
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (!Thread.currentThread().name.startsWith("revokt-loader")) {
                    runCatching { revokt.enforcement = Enforcement.OFF }.exceptionOrNull()?.let { thrown += it }
                    runCatching { revokt.policy = noneRequired }.exceptionOrNull()?.let { thrown += it }
                }
            }
        revokt = builder().seed(seed.source).open()
        revokt.start()
        // The seed is opened on start()'s thread for its header and again for its load: each call threw.
        assertTrue(thrown.size >= 2, "$thrown")
        assertTrue(
            thrown.all {
                it is IllegalStateException && "setter from the start() thread" in it.message.orEmpty()
            },
            "$thrown",
        )
        assertEquals(Enforcement.OBSERVE, revokt.enforcement)
        assertSame(RevoktPolicy.DEFAULT, revokt.policy)
        assertEquals(0, revokt.policyEpoch)
    }

    /** A `Revokt` whose built pair is STRICT under ENFORCE with no seed, for validateOrThrow's message. */
    private fun strictUnderEnforce(): Revokt = builder(Enforcement.ENFORCE).policy(RevoktPolicy.STRICT).open()
}
