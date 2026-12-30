// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.JvmStorage
import dev.revokt.LogLevel
import dev.revokt.Outcome
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.Verdict
import dev.revokt.jsse.fetch.TestPki
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.net.Socket
import java.nio.file.Path
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Spec §7.4 "The preload set" (test-plan.md `PreloadIndexTest`), the binding's half: an `INTERMEDIATES` install
 * republishes every live trust manager's index and the evaluator's under a new `AnchorSnapshot.id` whose
 * `preloadGenerationId` is the generation's, with no `getAcceptedIssuers()` call, and the next handshake walks the new
 * snapshot; a trust manager created later holds the published set from its creation, and one created before `start()`
 * holds the set the start task's first sync installed. The publication rules themselves are revokt-engine's
 * `PreloadIndexTest`.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class PreloadIndexWiringTest {
    @TempDir
    lateinit var dir: Path

    private val opened = ArrayList<Revokt>()
    private val logged: MutableList<Pair<LogLevel, String>> = Collections.synchronizedList(ArrayList())

    /** The anchor-set reads: `start()`'s, each creation's and the rebuilds'. */
    private val reads = AtomicInteger()

    private val trust = ScriptedTrust { reads.incrementAndGet().let { listOf(TestPki.ca) } }

    @AfterTest
    fun closeAll() {
        opened.forEach { it.close() }
    }

    private fun built(): Revokt {
        val builder =
            bare()
                .enforcement(Enforcement.OBSERVE)
                .revocationEngine(StubEngine())
                .logger(RevoktLogger { level, message, _ -> logged += level to message })
        builder.platformTrust = trust
        return builder.build().also { opened += it }
    }

    private fun RevoktTrustManager.snapshotId(): Long = assertNotNull(assertNotNull(status()).anchorSnapshotId)

    @Test
    fun `an install republishes every live trust manager's index and the evaluator's, reading no anchor again`() {
        val revokt = built()
        val early = revokt.trustManager(TestPki.recordingTrustManager())
        revokt.start()
        val default = revokt.trustManager
        val late = revokt.trustManager(TestPki.recordingTrustManager())
        val managers = listOf(early, default, late)
        val before = managers.map { it.snapshotId() }
        assertTrue(managers.all { it.preloadGenerationId == null })
        val readsBefore = reads.get()
        revokt.installPreload("1800000000000", listOf(TestPki.ca))
        val after = managers.map { it.snapshotId() }
        for ((b, a) in before.zip(after)) assertNotEquals(b, a, "a new id")
        assertEquals(listOf("1800000000000"), managers.map { it.preloadGenerationId }.distinct())
        assertEquals(readsBefore, reads.get(), "getAcceptedIssuers() is not called")
        assertEquals(managers.map { 1 }, managers.map { assertNotNull(it.status()).anchorCount })
        // The evaluator's index is the default trust manager's, republished once and still shared.
        assertSame(default.anchors, revokt.indexed)
        // The next handshake walks the new snapshot.
        default.checkServerTrusted(testChain, "UNKNOWN")
        assertTrue(
            logged.any { it.first == LogLevel.DEBUG && "anchorSnapshotId=${after[1]}" in it.second },
            "$logged",
        )
        val verdict = revokt.evaluate(testChain.toList())
        assertEquals("1800000000000", verdict.dataStates[Dataset.INTERMEDIATES]?.generationId)
        // The next install republishes again; the same generation served again republishes nothing.
        revokt.installPreload("1800000000000", listOf(TestPki.ca))
        assertEquals(after, managers.map { it.snapshotId() })
        revokt.installPreload("1800000003600", listOf(TestPki.ca, TestPki.wrongHost.certificate))
        assertEquals(listOf("1800000003600"), managers.map { it.preloadGenerationId }.distinct())
        assertTrue(managers.map { it.snapshotId() }.zip(after).all { (n, p) -> n != p })
    }

    @Test
    fun `the evaluator's own index, with no default trust manager, is republished too`() {
        val revokt = built()
        revokt.start()
        val before = assertNotNull(revokt.indexed)
        revokt.installPreload("1800000000000", listOf(TestPki.ca))
        val after = assertNotNull(revokt.indexed)
        assertNotEquals(before.snapshot.id, after.snapshot.id)
        assertEquals("1800000000000", after.snapshot.preloadGenerationId)
        // The default trust manager, created now, reuses it.
        assertSame(after, revokt.trustManager.anchors)
    }

    @Test
    fun `a trust manager created after the install holds the published set from its creation`() {
        val revokt = built()
        revokt.start()
        revokt.installPreload("1800000000000", listOf(TestPki.ca))
        val tm = revokt.trustManager(TestPki.recordingTrustManager())
        assertEquals("1800000000000", tm.preloadGenerationId)
    }

    @Test
    fun `a trust manager built over a set replaced meanwhile is republished once registered`() {
        val revokt = built()
        revokt.start()
        revokt.installPreload("1800000000000", listOf(TestPki.ca))
        val creator = Thread.currentThread()
        var armed = true
        // The creation reads the published set, then the delegate's anchors, during which another set is installed and
        // republished to every registered index: this one is not registered yet.
        trust.anchors = {
            if (armed && Thread.currentThread() === creator) {
                armed = false
                revokt.installPreload("1800000003600", listOf(TestPki.wrongHost.certificate))
            }
            listOf(TestPki.ca)
        }
        val tm = revokt.trustManager(TestPki.recordingTrustManager())
        assertTrue(!armed, "the install ran during the creation")
        checkNotNull(revokt.loader).submit {}.get(30, TimeUnit.SECONDS)
        assertEquals("1800000003600", tm.preloadGenerationId)
    }

    /**
     * The policy of the race: `INTERMEDIATES` required, and the split's two rules told apart (`NOT_ENROLLED` allowed,
     * `ISSUER_UNKNOWN_TO_MOZILLA` rejected).
     */
    private val splitting: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(setOf(Dataset.CRLITE, Dataset.INTERMEDIATES))
            .rule(Rule.ISSUER_UNKNOWN_TO_MOZILLA, Outcome.REJECT)
            .build()

    /**
     * A handshake while the loader is paused inside a real publication of set B (holding [TestPki.ca], the chain's
     * issuer) over set A (which does not), [before] or after B's republication to the indexes: either way it reads one
     * index, and its snapshot id, its split rule, its data state and its outcome all agree with that index's set; the
     * generation B is served only once every index holds it.
     */
    private fun handshakeDuringPublication(before: Boolean) {
        val builder =
            bare()
                .enforcement(Enforcement.OBSERVE)
                .policy(splitting)
                .revocationEngine(NotEnrolledEngine())
                .logger(RevoktLogger { level, message, _ -> logged += level to message })
        builder.platformTrust = trust
        val revokt = builder.build().also { opened += it }
        revokt.start()
        val tm = revokt.trustManager
        revokt.publishCrlite()
        revokt.installPreload("1800000000000", listOf(TestPki.wrongHost.certificate))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val prepare = revokt.preloadIndexes.publication.prepare
        revokt.preloadIndexes.publication.prepare = { set ->
            if (before) pause(entered, release)
            val commit = prepare(set)
            if (before) {
                commit
            } else {
                {
                    commit?.invoke()
                    pause(entered, release)
                }
            }
        }
        val install = thread(name = "install-b") { revokt.installPreload("1800000003600", listOf(TestPki.ca)) }
        try {
            assertTrue(entered.await(30, TimeUnit.SECONDS))
            // B is not served yet, either way.
            assertEquals(
                "1800000000000",
                revokt.runtime.snapshot.snapshot.datasets[Dataset.INTERMEDIATES]
                    ?.generationId,
            )
            val held = assertNotNull(tm.anchors)
            val verdict = revokt.evaluate(testChain.toList())
            val generation = verdict.dataStates[Dataset.INTERMEDIATES]?.generationId
            assertEquals(held.snapshot.preloadGenerationId, generation)
            assertEquals(if (before) "1800000000000" else "1800000003600", generation)
            assertTrue(
                logged.any {
                    it.first == LogLevel.DEBUG && "anchorSnapshotId=${held.snapshot.id}" in it.second
                },
            )
            assertTrue(Rule.NO_DATA !in verdict.firedRules, "${verdict.firedRules}")
            if (before) {
                assertEquals(setOf(Rule.ISSUER_UNKNOWN_TO_MOZILLA), verdict.firedRules)
                assertIs<Verdict.Rejected>(verdict)
            } else {
                assertEquals(setOf(Rule.NOT_ENROLLED), verdict.firedRules)
                assertIs<Verdict.Accepted>(verdict)
            }
        } finally {
            release.countDown()
            install.join(30_000)
        }
        assertEquals(
            "1800000003600",
            revokt.state.value.dataStates[Dataset.INTERMEDIATES]
                ?.generationId,
        )
        assertEquals("1800000003600", tm.preloadGenerationId)
        assertIs<Verdict.Accepted>(revokt.evaluate(testChain.toList()))
    }

    @Test
    fun `a handshake before the indexes hold the next set reads the previous one, coherently`() {
        handshakeDuringPublication(before = true)
    }

    @Test
    fun `a handshake once the indexes hold the next set reads it, though the generation is not served yet`() {
        handshakeDuringPublication(before = false)
    }

    /** Counts [entered] down and waits for [release], an interrupt (`close()`'s) deferred until it is released. */
    private fun pause(
        entered: CountDownLatch,
        release: CountDownLatch,
    ) {
        entered.countDown()
        var interrupted = false
        while (true) {
            try {
                if (release.await(30, TimeUnit.SECONDS)) break
            } catch (e: InterruptedException) {
                interrupted = true
            }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    /** A stored intermediates generation (the fixture's, empty) in a fresh store directory, and its id. */
    private fun stored(): Pair<RevoktStorage, String> {
        val store = JvmStorage.directory(dir.resolve("store"))
        val first = fixture(store)
        first.start()
        val generation = first.awaitIntermediates()
        first.close()
        return store to generation
    }

    /**
     * An instance over [store] whose syncs fail, so only the start task's store step serves the stored generation, under
     * the race's policy, with an engine that answers `NOT_ENROLLED` for every key.
     */
    private fun restarted(store: RevoktStorage): Revokt {
        val builder =
            Revokt
                .builder()
                .channel(CrliteChannel.COMPAT)
                .seed(ScriptedSeed({ TestSeed.bytes }).source)
                .remoteSettings(TestSeed.remoteSettings)
                .http(HttpFetcher { throw IOException("no network in tests") })
                .storage(store)
                .enforcement(Enforcement.OBSERVE)
                .policy(splitting)
                .revocationEngine(NotEnrolledKotlinEngine())
                .initialDataWaitMillis(30_000)
        builder.platformTrust = trust
        return builder.build().also { opened += it }
    }

    /**
     * A handshake on [tm] through an overload that waits at flow step 0 (spec §5.1), on its own thread; under the race's
     * policy the empty fixture set held gives `ISSUER_UNKNOWN_TO_MOZILLA`, no set `NOT_ENROLLED`, and no data `NO_DATA`.
     */
    private fun waitingHandshake(tm: RevoktTrustManager): Thread =
        thread(name = "waiting-handshake") { tm.checkServerTrusted(testChain, "UNKNOWN", null as Socket?) }

    /** The `INTERMEDIATES` generation [revokt]'s generation reference serves. */
    private fun served(revokt: Revokt): String? =
        revokt.runtime.snapshot.snapshot.datasets[Dataset.INTERMEDIATES]
            ?.generationId

    private fun Revokt.awaitStarted() {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (lifecycleState != RevoktLifecycle.STARTED) {
            check(System.nanoTime() < deadline) { "not STARTED" }
            Thread.onSpinWait()
        }
    }

    @Test
    fun `startup, snapshots before the store step - a waiting handshake proceeds once every index holds the set`() {
        val (store, generation) = stored()
        val revokt = restarted(store)
        val early = revokt.trustManager(TestPki.recordingTrustManager())
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        // The loader gated as it is about to serve the stored generation, so start() gives its snapshots first.
        val hook = checkNotNull(revokt.runtime.snapshot.beforePublish)
        revokt.runtime.snapshot.beforePublish = { next, expose ->
            if (next.datasets[Dataset.INTERMEDIATES]?.generationId != null && release.count > 0) pause(entered, release)
            hook(next, expose)
        }
        val starting = thread(name = "start") { revokt.start() }
        val handshake: Thread
        try {
            assertTrue(entered.await(30, TimeUnit.SECONDS))
            revokt.awaitStarted()
            assertNull(early.preloadGenerationId)
            handshake = waitingHandshake(early)
            awaitParked(handshake)
            assertFalse(revokt.readyFuture().isDone, "ready before the generation is served")
        } finally {
            release.countDown()
        }
        handshake.join(30_000)
        starting.join(30_000)
        assertEquals(generation, early.preloadGenerationId)
        val counters = revokt.counters()
        assertEquals(0, counters.wouldRejects.getValue(Rule.NO_DATA), "the handshake waited for the data")
        assertEquals(1, counters.wouldRejects.getValue(Rule.ISSUER_UNKNOWN_TO_MOZILLA), "it held the set")
    }

    @Test
    fun `startup, store step before the first snapshots - start() gives every index the set already published`() {
        val (store, generation) = stored()
        val revokt = restarted(store)
        val early = revokt.trustManager(TestPki.recordingTrustManager())
        // start() gated before its first snapshots until the loader serves the stored generation.
        revokt.preloadIndexes.beforeFirstSnapshots = {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (served(revokt) == null) {
                check(System.nanoTime() < deadline) { "the store step did not serve the generation" }
                Thread.onSpinWait()
            }
        }
        revokt.start()
        assertEquals(
            generation,
            revokt.preloadIndexes.publication.published
                ?.generationId,
        )
        assertEquals(generation, early.preloadGenerationId)
        val handshake = waitingHandshake(early)
        handshake.join(30_000)
        val counters = revokt.counters()
        assertEquals(0, counters.wouldRejects.getValue(Rule.NO_DATA))
        assertEquals(1, counters.wouldRejects.getValue(Rule.ISSUER_UNKNOWN_TO_MOZILLA), "it held the set")
    }

    @Test
    fun `a handshake draining through close() reads the set an install finishing during close() was served with`() {
        val builder =
            bare()
                .enforcement(Enforcement.OBSERVE)
                .policy(splitting)
                .revocationEngine(NotEnrolledEngine())
        builder.platformTrust = trust
        val revokt = builder.build().also { opened += it }
        revokt.start()
        val tm = revokt.trustManager
        revokt.publishCrlite()
        revokt.installPreload("1800000000000", listOf(TestPki.wrongHost.certificate))
        val verdicts = Collections.synchronizedList(ArrayList<Verdict>())
        revokt.addListener(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    verdicts += event.verdict
                }
            },
        ) { it.run() }
        // The handshake passes its lifecycle check in STARTED, then parks.
        val parked = CountDownLatch(1)
        val resume = CountDownLatch(1)
        revokt.handshakeGate.probe = { point ->
            if (point == HandshakeGate.Point.AFTER_STEP_0 && Thread.currentThread().name == "draining") {
                pause(parked, resume)
            }
        }
        val handshake = thread(name = "draining") { tm.checkServerTrusted(testChain, "UNKNOWN") }
        assertTrue(parked.await(30, TimeUnit.SECONDS))
        // The loader gated as it is about to serve B, until close() has flipped to CLOSED; the handshake runs to its
        // end the moment B is served, before the loader goes on.
        val gated = CountDownLatch(1)
        val ungate = CountDownLatch(1)
        var servedAtRelease: String? = null
        val hook = checkNotNull(revokt.runtime.snapshot.beforePublish)
        revokt.runtime.snapshot.beforePublish = { next, expose ->
            if (next.datasets[Dataset.INTERMEDIATES]?.generationId == "1800000003600") {
                pause(gated, ungate)
                hook(next) {
                    expose()
                    // The reference serves B now, and only then is the handshake released.
                    servedAtRelease = served(revokt)
                    resume.countDown()
                    joinUninterruptibly(handshake)
                }
            } else {
                hook(next, expose)
            }
        }
        val install =
            thread(name = "install-b") {
                runCatching { revokt.installPreload("1800000003600", listOf(TestPki.ca)) }
            }
        assertTrue(gated.await(30, TimeUnit.SECONDS))
        val closing = thread(name = "close") { revokt.close() }
        try {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (revokt.lifecycleState != RevoktLifecycle.CLOSED) {
                check(System.nanoTime() < deadline) { "not CLOSED" }
                Thread.onSpinWait()
            }
        } finally {
            // The handshake is resumed by the loader, once B is served.
            ungate.countDown()
        }
        closing.join(30_000)
        install.join(30_000)
        // Only the exposure callback releases the handshake: still parked here is a failure, released so it ends.
        val releasedByLoader = resume.count == 0L
        resume.countDown()
        handshake.join(30_000)
        assertTrue(releasedByLoader, "the loader never served B, so the handshake was never released")
        assertEquals("1800000003600", servedAtRelease, "B was served when the handshake was released")
        val verdict = verdicts.single()
        // B holds the chain's issuer: NOT_ENROLLED, allowed; A's index would have given ISSUER_UNKNOWN_TO_MOZILLA.
        assertEquals("1800000003600", verdict.dataStates[Dataset.INTERMEDIATES]?.generationId)
        assertEquals(setOf(Rule.NOT_ENROLLED), verdict.firedRules)
        assertIs<Verdict.Accepted>(verdict)
        assertEquals("1800000003600", tm.preloadGenerationId)
    }

    /** Joins [t], an interrupt (`close()`'s, on the loader) deferred until it has ended. */
    private fun joinUninterruptibly(t: Thread) {
        var interrupted = false
        while (t.isAlive) {
            try {
                t.join(30_000)
            } catch (e: InterruptedException) {
                interrupted = true
            }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    /** The recorded exchange, or every request failing while [failing]. */
    private class Switchable : HttpFetcher {
        private val inner = TestSeed.FixtureFetcher()

        @Volatile var failing = false

        override fun fetch(request: FetchRequest): FetchResponse =
            if (failing) throw IOException("no network in tests") else inner.fetch(request)
    }

    @Test
    fun `a reset whose first sync fails unpublishes the set, and state, indexes and verdicts agree`() {
        val fetcher = Switchable()
        val revokt = fixture(JvmStorage.directory(dir.resolve("store")), fetcher)
        val early = revokt.trustManager(TestPki.recordingTrustManager())
        revokt.start()
        revokt.awaitIntermediates()
        val installed = early.snapshotId()
        fetcher.failing = true
        revokt.resetStoredDataAsync().get(30, TimeUnit.SECONDS)
        // The reset's first sync, queued before it completed, has run once a later loader task has.
        checkNotNull(revokt.loader).submit {}.get(30, TimeUnit.SECONDS)
        assertNull(
            revokt.state.value.dataStates[Dataset.INTERMEDIATES]
                ?.generationId,
        )
        assertNull(early.preloadGenerationId)
        assertNull(revokt.trustManager.preloadGenerationId)
        assertNull(revokt.indexed?.snapshot?.preloadGenerationId)
        assertNull(revokt.evaluate(testChain.toList()).dataStates[Dataset.INTERMEDIATES]?.generationId)
        assertNotEquals(installed, early.snapshotId())
        assertEquals(1, assertNotNull(early.status()).anchorCount, "the anchors are kept")
    }

    /** §8 "Resumed sessions": what such a connection was accepted under is not what the reset leaves. */
    @Test
    fun `a connection opened while a reset drops the set keeps no session for the next one`() {
        val fetcher = Switchable()
        val revokt = fixture(JvmStorage.directory(dir.resolve("store")), fetcher, SeedSource.none())
        val context = revokt.sslContext()
        revokt.start()
        val generation = revokt.awaitIntermediates()
        fetcher.failing = true
        val prepare = revokt.preloadIndexes.publication.prepare
        var meanwhile: Any? = null
        revokt.preloadIndexes.publication.prepare = { set ->
            val commit = prepare(set)
            if (set != null) {
                commit
            } else {
                {
                    // The reset's generation is served; the indexes still hold the dropped set, which a handshake reads.
                    assertNull(served(revokt))
                    assertEquals(generation, revokt.indexed?.snapshot?.preloadGenerationId)
                    meanwhile = context.clientSessionContext
                    commit?.invoke()
                }
            }
        }
        revokt.resetStoredDataAsync().get(30, TimeUnit.SECONDS)
        checkNotNull(revokt.loader).submit {}.get(30, TimeUnit.SECONDS)
        assertNull(revokt.indexed?.snapshot?.preloadGenerationId)
        assertNotSame(assertNotNull(meanwhile), context.clientSessionContext)
    }

    @Test
    fun `a reset whose first sync reinstalls the same signed timestamp publishes the set again`() {
        val revokt = fixture(JvmStorage.directory(dir.resolve("store")))
        val early = revokt.trustManager(TestPki.recordingTrustManager())
        revokt.start()
        val generation = revokt.awaitIntermediates()
        val installed = early.snapshotId()
        revokt.resetStoredDataAsync().get(30, TimeUnit.SECONDS)
        checkNotNull(revokt.loader).submit {}.get(30, TimeUnit.SECONDS)
        assertEquals(
            generation,
            revokt.state.value.dataStates[Dataset.INTERMEDIATES]
                ?.generationId,
        )
        assertEquals(generation, early.preloadGenerationId)
        assertEquals(generation, revokt.trustManager.preloadGenerationId)
        assertEquals(generation, revokt.evaluate(testChain.toList()).dataStates[Dataset.INTERMEDIATES]?.generationId)
        // Unpublished by the reset, published again by the install: a new id.
        assertNotEquals(installed, early.snapshotId())
    }

    /** An instance over the test seed's recorded exchange ([fetcher]), whose intermediates collection is empty. */
    private fun fixture(
        storage: RevoktStorage = RevoktStorage.inMemory(),
        fetcher: HttpFetcher = TestSeed.FixtureFetcher(),
        seed: SeedSource = ScriptedSeed({ TestSeed.bytes }).source,
    ): Revokt {
        val builder =
            Revokt
                .builder()
                .channel(CrliteChannel.COMPAT)
                .seed(seed)
                .remoteSettings(TestSeed.remoteSettings)
                .http(fetcher)
                .storage(storage)
                .enforcement(Enforcement.OBSERVE)
                .revocationEngine(CountingEngine())
                .logger(RevoktLogger { level, message, _ -> logged += level to message })
        builder.platformTrust = trust
        return builder.build().also { opened += it }
    }

    private fun Revokt.awaitIntermediates(): String =
        runBlocking {
            withTimeout(30_000) { state.first { it.dataStates[Dataset.INTERMEDIATES]?.generationId != null } }
        }.dataStates.getValue(Dataset.INTERMEDIATES).generationId!!

    private fun Revokt.assertHeldEverywhere(
        generation: String,
        early: RevoktTrustManager,
    ) {
        assertEquals(generation, early.preloadGenerationId)
        assertEquals(generation, trustManager.preloadGenerationId)
        assertEquals(generation, indexed?.snapshot?.preloadGenerationId)
        assertEquals(generation, evaluate(testChain.toList()).dataStates[Dataset.INTERMEDIATES]?.generationId)
        assertNull(logged.firstOrNull { it.first == LogLevel.ERROR }, "$logged")
    }

    @Test
    fun `the start task's first sync installs the fixture's intermediates, and every index holds the set`() {
        val revokt = fixture()
        val early = revokt.trustManager(TestPki.recordingTrustManager())
        revokt.start()
        // The set is republished before the state that names the generation is published.
        revokt.assertHeldEverywhere(revokt.awaitIntermediates(), early)
    }
}
