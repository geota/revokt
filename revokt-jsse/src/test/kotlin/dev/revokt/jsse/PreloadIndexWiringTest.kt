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
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.jsse.fetch.TestPki
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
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
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.TimeSource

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
        val republish = revokt.preloads.republish
        revokt.preloads.republish = { set ->
            if (before) {
                entered.countDown()
                release.await(30, TimeUnit.SECONDS)
            }
            republish(set)
            if (!before) {
                entered.countDown()
                release.await(30, TimeUnit.SECONDS)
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
            assertTrue(Rule.NO_DATA !in verdict.rules, "${verdict.rules}")
            if (before) {
                assertEquals(setOf(Rule.ISSUER_UNKNOWN_TO_MOZILLA), verdict.rules)
                assertIs<Verdict.Rejected>(verdict)
            } else {
                assertEquals(setOf(Rule.NOT_ENROLLED), verdict.rules)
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

    @Test
    fun `readiness waits until every index holds the served set`() {
        val store = JvmStorage.directory(dir.resolve("store"))
        val first = fixture(store)
        first.start()
        val generation = first.awaitIntermediates()
        first.close()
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
                .revocationEngine(CountingEngine())
                .awaitDataMillis(200)
        builder.platformTrust = trust
        val revokt = builder.build().also { opened += it }
        val early = revokt.trustManager(TestPki.recordingTrustManager())
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val republish = revokt.preloads.republish
        // The loader paused after the store step's republication, before the generation is served.
        revokt.preloads.republish = { set ->
            republish(set)
            if (set != null) {
                entered.countDown()
                release.await(30, TimeUnit.SECONDS)
            }
        }
        val starting = thread(name = "start") { revokt.start() }
        try {
            assertTrue(entered.await(30, TimeUnit.SECONDS))
            // start() returns once its bounded wait for the paused start task ends, having published the state.
            starting.join(30_000)
            assertFalse(starting.isAlive)
            assertNull(
                revokt.runtime.snapshot.snapshot.datasets[Dataset.INTERMEDIATES]
                    ?.generationId,
            )
            assertFalse(revokt.readyFuture().isDone, "ready before the generation is served")
            assertNull(
                revokt.state.value.dataStates[Dataset.INTERMEDIATES]
                    ?.generationId,
            )
        } finally {
            release.countDown()
        }
        revokt.readyFuture().get(30, TimeUnit.SECONDS)
        starting.join(30_000)
        assertEquals(generation, early.preloadGenerationId)
        assertEquals(generation, revokt.trustManager.preloadGenerationId)
        val verdict = revokt.evaluate(testChain.toList())
        assertEquals(generation, verdict.dataStates[Dataset.INTERMEDIATES]?.generationId)
        assertTrue(Rule.NO_DATA !in verdict.rules, "${verdict.rules}")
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
        revokt.resetStateAsync().get(30, TimeUnit.SECONDS)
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

    @Test
    fun `a reset whose first sync reinstalls the same signed timestamp publishes the set again`() {
        val revokt = fixture(JvmStorage.directory(dir.resolve("store")))
        val early = revokt.trustManager(TestPki.recordingTrustManager())
        revokt.start()
        val generation = revokt.awaitIntermediates()
        val installed = early.snapshotId()
        revokt.resetStateAsync().get(30, TimeUnit.SECONDS)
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
        timeSource: TimeSource = TimeSource.Monotonic,
    ): Revokt {
        val builder =
            Revokt
                .builder()
                .channel(CrliteChannel.COMPAT)
                .seed(ScriptedSeed({ TestSeed.bytes }).source)
                .remoteSettings(TestSeed.remoteSettings)
                .http(fetcher)
                .storage(storage)
                .enforcement(Enforcement.OBSERVE)
                .revocationEngine(CountingEngine())
                .logger(RevoktLogger { level, message, _ -> logged += level to message })
        builder.platformTrust = trust
        builder.timeSource = timeSource
        return builder.build().also { opened += it }
    }

    /**
     * The monotonic clock, whose first reading on [thread] (`start()`'s flip, its only reading there) waits until
     * [ready]: so the loader's start task runs its store step, and the publish after it, before the flip.
     */
    private class FlipAfter(
        private val ready: () -> Boolean,
    ) : TimeSource {
        @Volatile var thread: Thread? = null

        @Volatile var waited = false

        override fun markNow(): TimeSource.Monotonic.ValueTimeMark {
            if (Thread.currentThread() === thread) {
                thread = null
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
                while (!ready() && System.nanoTime() < deadline) Thread.sleep(1)
                waited = ready()
            }
            return TimeSource.Monotonic.markNow()
        }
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

    @Test
    fun `a stored intermediates generation the start task serves before the flip is held by every index`() {
        val store = JvmStorage.directory(dir.resolve("store"))
        val first = fixture(store)
        first.start()
        val generation = first.awaitIntermediates()
        first.close()
        // No sync installs here: the store step serves the stored generation before the flip. Its republication and
        // start()'s first snapshots are serialised by the preload lock, so whichever runs first, every index holds the
        // set (spec §7.4).
        lateinit var revokt: Revokt
        val clock =
            FlipAfter {
                revokt.state.value.dataStates[Dataset.INTERMEDIATES]
                    ?.generationId != null
            }
        revokt = fixture(store, HttpFetcher { throw IOException("no network in tests") }, clock)
        val early = revokt.trustManager(TestPki.recordingTrustManager())
        clock.thread = Thread.currentThread()
        revokt.start()
        assertTrue(clock.waited, "the store step's publish ran before the flip")
        assertEquals(generation, revokt.awaitIntermediates())
        revokt.assertHeldEverywhere(generation, early)
    }
}
