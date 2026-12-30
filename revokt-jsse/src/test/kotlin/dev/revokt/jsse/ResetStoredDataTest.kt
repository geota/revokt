// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.jsse

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.JvmStorage
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevocationEngine
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktListener
import dev.revokt.RevoktState
import dev.revokt.RevoktStorage
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.Verdict
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.jsse.fetch.TestPki
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * `resetStoredData()`, `resetStoredDataBlocking()` and `resetStoredDataAsync()` as `Revokt` wires them (spec §4 `resetStoredData`, test-plan
 * (h)): `STARTED` only, a loader task that keeps `store.version` and `.lock`, re-serves the seed with the anchor
 * snapshots untouched, is never `NO_DATA` while the previous generation is
 * published, queues the first sync before it completes, completes on the I/O executor and is failed by `close()`. The
 * data side's rules (the delete, the swap, the empty snapshot) are `CrliteRuntimeResetTest`'s.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ResetStoredDataTest {
    @TempDir
    lateinit var dir: Path

    private val opened = ArrayList<Revokt>()
    private val holds = ArrayList<CountDownLatch>()
    private val ioThreads = AtomicInteger()
    private val io: ExecutorService =
        Executors.newCachedThreadPool {
            Thread(
                it,
                "reset-io-${ioThreads.incrementAndGet()}",
            ).apply { isDaemon = true }
        }

    @AfterTest
    fun closeAll() {
        holds.forEach { it.countDown() }
        opened.forEach { it.close() }
        io.shutdownNow()
    }

    private class TestTrust(
        val delegate: X509TrustManager = TestPki.recordingTrustManager(),
    ) : PlatformTrust {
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

    /** The fixture's exchange, each request counted, the monitor's counting down [polled]. */
    private class CountingFetcher : HttpFetcher {
        private val inner = TestSeed.FixtureFetcher()
        val requests = AtomicInteger()

        @Volatile var polled = CountDownLatch(1)
        val polls = AtomicInteger()

        /** When set, the next monitor request counts down [entered] and waits on it. */
        @Volatile var hold: CountDownLatch? = null
        val entered = CountDownLatch(1)

        override fun fetch(request: FetchRequest): FetchResponse {
            requests.incrementAndGet()
            if ("monitor/collections/changes" in request.url) {
                polls.incrementAndGet()
                polled.countDown()
                hold?.let {
                    hold = null
                    entered.countDown()
                    it.await(30, TimeUnit.SECONDS)
                }
            }
            // The recording has the whole collection only: a `_since` request at the seed's <ts> gets it as served,
            // the same records at the same <ts>, so the sync is UNCHANGED.
            val url = request.url.replace(Regex("&_since=[0-9]+"), "")
            return inner.fetch(
                if (url == request.url) {
                    request
                } else {
                    FetchRequest
                        .Builder()
                        .url(url)
                        .headers(request.headers)
                        .maxBodyBytes(request.maxBodyBytes)
                        .timeoutMillis(request.timeoutMillis)
                        .build()
                },
            )
        }
    }

    private val chain: List<X509Certificate> = listOf(TestPki.loopback.certificate, TestPki.ca)

    /** The seed generation's id, which the fixture's sync serves too. */
    private fun Revokt.crliteId(): String? = state.value.dataStates[Dataset.CRLITE]?.generationId

    /**
     * A seeded `DEFAULT` instance under `OBSERVE` over the directory store at [root], the test seed loaded on the loader
     * and its first sync answered by the fixture's exchange ([fetcher]).
     */
    private fun seeded(
        seed: ScriptedSeed = ScriptedSeed({ TestSeed.bytes }),
        fetcher: HttpFetcher = CountingFetcher(),
        root: Path = dir.resolve("store"),
        engine: RevocationEngine = CountingEngine(),
        storage: RevoktStorage = JvmStorage.directory(root),
        source: SeedSource = seed.source,
    ): Revokt =
        Revokt
            .builder()
            .channel(CrliteChannel.COMPAT)
            .seed(source)
            .remoteSettings(TestSeed.remoteSettings)
            .http(fetcher)
            .enforcement(Enforcement.OBSERVE)
            .storage(storage)
            .ioExecutor(io)
            .revocationEngine(engine)
            .also {
                it.platformTrust = TestTrust()
            }.build()
            .also { opened += it }

    private fun Revokt.started(): Revokt =
        apply {
            start()
            readyFuture().get(30, TimeUnit.SECONDS)
            assertNotNull(crliteId(), "the seed is live")
        }

    private fun Revokt.crlite(verdict: Verdict) = assertNotNull(verdict.dataStates[Dataset.CRLITE])

    @Test
    fun `CREATED throws, for every form, and so does CLOSED`() {
        val revokt =
            bare()
                .enforcement(
                    Enforcement.OBSERVE,
                ).revocationEngine(StubEngine())
                .build()
                .also { opened += it }
        assertFailsWith<IllegalStateException> { revokt.resetStoredDataAsync() }
        assertFailsWith<IllegalStateException> { revokt.resetStoredDataBlocking() }
        assertFailsWith<IllegalStateException> { runBlocking { revokt.resetStoredData() } }
        revokt.start()
        revokt.close()
        assertFailsWith<IllegalStateException> { revokt.resetStoredDataAsync() }
        assertFailsWith<IllegalStateException> { revokt.resetStoredDataBlocking() }
        assertFailsWith<IllegalStateException> { runBlocking { revokt.resetStoredData() } }
    }

    @Test
    fun `h - a reset re-serves the seed, keeps store version and lock, and anchors`() {
        val root = dir.resolve("store")
        val revokt = seeded(root = root).started()
        val seedId = revokt.crliteId()
        val tm = revokt.trustManager
        val first = revokt.evaluate(chain)
        revokt.evaluate(chain)
        val anchors = AnchorSnapshots.anchorMaterial(assertNotNull(tm.anchors).snapshot)
        revokt.resetStoredDataAsync().get(30, TimeUnit.SECONDS)
        val after = revokt.evaluate(chain)
        // The anchors are untouched; the id advances only as the reset unpublishes the preload set (spec §7.4).
        assertSame(anchors, AnchorSnapshots.anchorMaterial(assertNotNull(tm.anchors).snapshot))
        assertEquals(seedId, revokt.crlite(after).generationId)
        assertTrue(revokt.crlite(after).fromSeed)
        assertTrue(Rule.NO_DATA !in revokt.crlite(first).firedRules && Rule.NO_DATA !in revokt.crlite(after).firedRules)
        assertTrue(Files.isRegularFile(root.resolve("store.version")))
        assertTrue(Files.exists(root.resolve(".lock")))
        // The lock is still held: a second instance on the same directory, after close(), starts as its owner.
        revokt.close()
        val next = seeded(root = root).started()
        assertFalse(next.state.value.storageFallback)
        assertEquals(seedId, next.crliteId())
    }

    /** A test seed whose next open on the loader, once [armed], waits on [held] after counting down [entered]. */
    private inner class HeldSeed {
        @Volatile var armed = false
        val entered = CountDownLatch(1)
        val held = CountDownLatch(1).also { holds += it }
        val seed =
            ScriptedSeed({ TestSeed.bytes }) {
                if (armed && Thread.currentThread().name.startsWith("revokt-loader")) {
                    armed = false
                    entered.countDown()
                    held.await(30, TimeUnit.SECONDS)
                }
            }

        fun awaitEntered() = assertTrue(entered.await(30, TimeUnit.SECONDS), "the reset reached the seed")
    }

    @Test
    fun `a handshake during the reset is never NO_DATA while the previous generation is published`() {
        val held = HeldSeed()
        val revokt = seeded(held.seed).started()
        val seedId = revokt.crliteId()
        held.armed = true
        val reset = revokt.resetStoredDataAsync()
        held.awaitEntered()
        val during = AtomicReference<Verdict>()
        thread(name = "reset-handshake") { during.set(revokt.evaluate(chain)) }.join(30_000)
        held.held.countDown()
        reset.get(30, TimeUnit.SECONDS)
        val afterwards = revokt.evaluate(chain)
        for (verdict in listOf(during.get(), afterwards)) {
            val crlite = revokt.crlite(assertNotNull(verdict))
            assertEquals(seedId, crlite.generationId)
            assertTrue(Rule.NO_DATA !in crlite.firedRules, "${crlite.firedRules}")
        }
        assertEquals(0, revokt.counters().wouldRejects.getValue(Rule.NO_DATA))
    }

    @Test
    fun `the reset queues the first sync, which the due-time gate finds due although a success was just recorded`() {
        val fetcher = CountingFetcher()
        val revokt = seeded(fetcher = fetcher).started()
        assertTrue(fetcher.polled.await(30, TimeUnit.SECONDS), "the start task's first sync")
        // CRLite UNCHANGED; OneCRL, which a seedFormat 1 seed does not carry, and the intermediates and the log
        // list, which no seed carries, INSTALLED (onecrl.md §2, spec §7.4, ct-logs.md).
        val first = revokt.state.value.lastSync
        assertEquals(SyncOutcome.INSTALLED, first?.outcome, "$first")
        assertEquals(setOf(Dataset.ONECRL, Dataset.INTERMEDIATES, Dataset.CT_LOGS), first?.installed?.keys, "$first")
        // The start task's first sync succeeded just now: an automatic trigger is skipped.
        assertNull(revokt.syncIfDue().get(30, TimeUnit.SECONDS))
        fetcher.polled = CountDownLatch(1)
        revokt.resetStoredDataAsync().get(30, TimeUnit.SECONDS)
        assertTrue(fetcher.polled.await(30, TimeUnit.SECONDS), "the reset's first sync ran, with no sync() call")
    }

    @Test
    fun `a sync arriving after the reset joins its queued first sync`() {
        val fetcher = CountingFetcher()
        val revokt = seeded(fetcher = fetcher).started()
        assertTrue(fetcher.polled.await(30, TimeUnit.SECONDS), "the start task's first sync")
        val held = CountDownLatch(1).also { holds += it }
        fetcher.hold = held
        val polls = fetcher.polls.get()
        revokt.resetStoredDataAsync().get(30, TimeUnit.SECONDS)
        // The reset completed with its first sync queued; the sync() below finds it queued or running, never ended.
        val joined = revokt.syncAsync()
        assertTrue(fetcher.entered.await(30, TimeUnit.SECONDS), "the first sync ran")
        held.countDown()
        // The reset deleted the OneCRL, intermediates and log list generations too, which the seed does not carry: the
        // first sync installs them again.
        val result = joined.get(30, TimeUnit.SECONDS)
        assertEquals(
            SyncOutcome.INSTALLED to setOf(Dataset.ONECRL, Dataset.INTERMEDIATES, Dataset.CT_LOGS),
            result.outcome to result.installed.keys,
            "$result",
        )
        assertEquals(polls + 1, fetcher.polls.get(), "one sync: the call joined the reset's first sync")
    }

    /** A map store whose deletes of keys matching [failDelete] throw: `RevoktStorage.of`'s contract, no key checks. */
    private class FailingDeletes(
        val failDelete: (String) -> Boolean,
    ) : StorageBackend {
        private val files = ConcurrentHashMap<String, ByteArray>()

        @Volatile var failing = false

        override fun read(
            name: String,
            maxBytes: Long,
        ): ByteArray? = files[name]?.copyOf()

        override fun write(
            name: String,
            bytes: ByteArray,
        ) {
            files[name] = bytes.copyOf()
        }

        override fun delete(name: String) {
            if (failing && failDelete(name)) throw IOException("the disk refused $name")
            files.remove(name)
        }

        override fun names(): Set<String> = files.keys.toSet()

        override fun lock(): AutoCloseable = AutoCloseable { }
    }

    @Test
    fun `a delete that throws mid-reset fails the call, keeps the live generation, and still queues the first sync`() {
        val backend = FailingDeletes { "/blobs/" in it }
        val fetcher = CountingFetcher()
        val revokt = seeded(fetcher = fetcher, storage = RevoktStorage.of(backend)).started()
        assertTrue(fetcher.polled.await(30, TimeUnit.SECONDS), "the start task's first sync")
        val seedId = revokt.crliteId()
        val failures = revokt.counters().storeFailures
        backend.failing = true
        fetcher.polled = CountDownLatch(1)
        val e = assertFailsWith<ExecutionException> { revokt.resetStoredDataAsync().get(30, TimeUnit.SECONDS) }
        assertIs<IOException>(assertIs<IllegalStateException>(e.cause).cause)
        assertEquals(seedId, revokt.crliteId(), "the live generation is kept")
        val verdict = revokt.evaluate(chain)
        assertTrue(Rule.NO_DATA !in revokt.crlite(verdict).firedRules)
        assertEquals(failures + 1, revokt.counters().storeFailures)
        assertTrue(backend.names().none { it.endsWith("/current") }, "the pointer went before the blobs")
        assertTrue(backend.names().contains("store.version"))
        assertTrue(fetcher.polled.await(30, TimeUnit.SECONDS), "the first sync is queued all the same")
    }

    @Test
    fun `a reset whose publish throws fails its future, before handshakes read the new generation and after`() {
        for (thrown in listOf(IllegalStateException("hook"), OutOfMemoryError("hook"))) {
            for (exposed in listOf(false, true)) {
                val what = "$thrown, exposed=$exposed"
                lateinit var revokt: Revokt
                val armed = AtomicBoolean(false)
                val fail = AtomicBoolean(false)
                // Armed from the reset's own seed open, on the loader, so that no sync's publish is the one that throws.
                val seed = ScriptedSeed({ TestSeed.bytes }) { if (armed.getAndSet(false)) fail.set(true) }
                val engine = CountingEngine()
                val noFeed = HttpFetcher { throw IOException("no feed") }
                val root = dir.resolve("publish-${thrown is Error}-$exposed")
                revokt = seeded(seed, noFeed, root, engine).started()
                val ref = revokt.runtime.snapshot
                val before = assertNotNull(ref.snapshot.crlite)
                ref.beforePublish = { _, expose ->
                    val failing = fail.getAndSet(false)
                    if (!failing || exposed) expose()
                    if (failing) throw thrown
                }
                armed.set(true)
                val e =
                    assertFailsWith<ExecutionException>(
                        what,
                    ) { revokt.resetStoredDataAsync().get(30, TimeUnit.SECONDS) }
                val cause = if (thrown is Error) e.cause else assertIs<IllegalStateException>(e.cause).cause
                assertSame(thrown, cause, what)
                assertEquals(exposed, ref.snapshot.crlite !== before, what)
                assertEquals(if (exposed) 0 else 1, engine.discards.get(), what)
                val rules = revokt.evaluate(chain).firedRules
                assertTrue(Rule.NO_DATA !in rules && Rule.ENGINE_ERROR !in rules, "$what: $rules")
                revokt.close()
            }
        }
    }

    @Test
    fun `a reset swaps a synced generation for the seed, and a handshake during it still sees the synced one`() {
        val root = dir.resolve("synced")
        // A first instance with no seed syncs the fixture's collection into the store: a generation not from the seed.
        val first = seeded(root = root, source = SeedSource.none())
        first.start()
        first.readyFuture().get(30, TimeUnit.SECONDS)
        first.close()
        val held = HeldSeed()
        val revokt = seeded(held.seed, root = root).started()
        val before = revokt.crlite(revokt.evaluate(chain))
        assertFalse(before.fromSeed, "the stored synced generation is served")
        held.armed = true
        val reset = revokt.resetStoredDataAsync()
        held.awaitEntered()
        val during = AtomicReference<Verdict>()
        thread(name = "reset-handshake") { during.set(revokt.evaluate(chain)) }.join(30_000)
        held.held.countDown()
        reset.get(30, TimeUnit.SECONDS)
        val inFlight = revokt.crlite(assertNotNull(during.get()))
        assertFalse(inFlight.fromSeed, "the synced generation stays published during the reset")
        val after = revokt.crlite(revokt.evaluate(chain))
        assertTrue(after.fromSeed, "the seed is served once the reset swapped")
        assertTrue(listOf(before, inFlight, after).none { Rule.NO_DATA in it.firedRules })
    }

    @Test
    fun `close() interrupting the re-run swaps nothing, so the old generation stays until close() drains`() {
        val held = HeldSeed()
        val engine = CountingEngine()
        val revokt = seeded(held.seed, engine = engine).started()
        val before = revokt.runtime.snapshot.snapshot.generationEpoch
        held.armed = true
        val reset = revokt.resetStoredDataAsync()
        held.awaitEntered()
        // close() fails the call, then interrupts the loader, which is waiting in the re-run's seed open.
        revokt.close()
        val e = assertFailsWith<ExecutionException> { reset.get(30, TimeUnit.SECONDS) }
        assertEquals("closed", assertIs<IllegalStateException>(e.cause).message)
        val after = revokt.runtime.snapshot.snapshot.generationEpoch
        assertEquals(before + 1, after, "the interrupted re-run published nothing: the one publish is close()'s own")
        assertEquals(0, engine.discards.get())
        assertEquals(1, engine.closes.get())
    }

    @Test
    fun `resetStoredDataAsync completes on the io executor, and a second call during a reset joins it`() {
        val held = HeldSeed()
        val engine = CountingEngine()
        val revokt = seeded(held.seed, engine = engine).started()
        val completedOn = revokt.resetStoredDataAsync().thenApply { Thread.currentThread().name }
        assertTrue(completedOn.get(30, TimeUnit.SECONDS).startsWith("reset-io-"), completedOn.get())
        val prepares = engine.prepares.get()
        held.armed = true
        val first = revokt.resetStoredDataAsync()
        held.awaitEntered()
        val joined = revokt.resetStoredDataAsync()
        held.held.countDown()
        first.get(30, TimeUnit.SECONDS)
        joined.get(30, TimeUnit.SECONDS)
        assertEquals(prepares + 1, engine.prepares.get(), "one reset ran: the second call joined it")
    }

    @Test
    fun `close fails a pending reset of every form with closed`() {
        val held = HeldSeed()
        val revokt = seeded(held.seed).started()
        held.armed = true
        val async = revokt.resetStoredDataAsync()
        held.awaitEntered()
        val blocking = AtomicReference<Throwable?>()
        val suspending = AtomicReference<Throwable?>()
        val waiters =
            listOf(
                thread(
                    name = "reset-blocking",
                ) { blocking.set(runCatching { revokt.resetStoredDataBlocking() }.exceptionOrNull()) },
                thread(name = "reset-suspend") {
                    suspending.set(runCatching { runBlocking { revokt.resetStoredData() } }.exceptionOrNull())
                },
            )
        // Both joined the held reset before close() runs: each is queued on the one pending future.
        while (waiters.any { it.state != Thread.State.WAITING && it.state != Thread.State.TIMED_WAITING }) {
            Thread
                .onSpinWait()
        }
        val closer = thread(name = "reset-close") { revokt.close() }
        val e = assertFailsWith<ExecutionException> { async.get(30, TimeUnit.SECONDS) }
        assertEquals("closed", assertIs<IllegalStateException>(e.cause).message)
        waiters.forEach { it.join(30_000) }
        assertEquals("closed", assertIs<IllegalStateException>(blocking.get()).message)
        assertEquals("closed", assertIs<IllegalStateException>(suspending.get()).message)
        held.held.countDown()
        closer.join(30_000)
    }

    @Test
    fun `resetStoredDataBlocking on the loader thread throws instead of waiting for itself`() {
        val thrown = AtomicReference<Throwable?>()
        val caught = CountDownLatch(1)
        val revokt = seeded().started()
        // A listener on a direct executor runs on the publishing thread: the reset task's publish is the loader's.
        revokt.addListener(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) = Unit

                override fun onStateChanged(state: RevoktState) {
                    if (Thread.currentThread().name.startsWith("revokt-loader")) {
                        thrown.compareAndSet(null, runCatching { revokt.resetStoredDataBlocking() }.exceptionOrNull())
                        caught.countDown()
                    }
                }
            },
        ) { it.run() }
        // The reset's publish, or its first sync's, is on the loader.
        revokt.resetStoredDataAsync().get(30, TimeUnit.SECONDS)
        assertTrue(caught.await(30, TimeUnit.SECONDS), "a state published on the loader")
        val error = assertIs<IllegalStateException>(thrown.get())
        assertTrue("loader thread" in error.message.orEmpty(), error.message)
        revokt.resetStoredDataBlocking()
        assertNotNull(revokt.crliteId())
    }

    @Test
    fun `the suspend form resets and returns once the seed is served again`() {
        val revokt = seeded().started()
        runBlocking { revokt.resetStoredData() }
        assertNotNull(revokt.crliteId())
    }
}
