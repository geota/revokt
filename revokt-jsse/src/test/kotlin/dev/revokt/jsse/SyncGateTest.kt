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
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Spec §5.1 "The due-time gate" in the JVM binding (test-plan.md `SyncGateTest`, with revokt-engine's `SyncGateTest`
 * for the data side): `sync()`, `syncAsync()` and `syncBlocking()` are never gated, an explicit call that joins a queued
 * automatic sync lifts the gate for it, one after the start task's skip queues its own, a scheduled sync the gate skips
 * is rescheduled at the success + `POLL_INTERVAL` plus the jitter, and the internal `syncIfDue()` completes with null on
 * a skip. Over `JvmStorage`, the test seed and its recorded Remote Settings exchange (so a sync ends `UNCHANGED` and
 * writes the success), a fake clock, a fixed random source and a timer the test fires; no test waits real time for a
 * sync.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class SyncGateTest {
    private val minute = 60_000L
    private val hour = 60 * minute
    private val interval = 6 * hour
    private val seedRandom = 7

    /** The jitters an instance draws, in order, from its fixed random source: uniform in `[0, 36 min)`. */
    private val jitters = Random(seedRandom).let { r -> List(3) { r.nextLong(36 * minute) } }

    private val opened = ArrayList<Revokt>()
    private val io: ExecutorService = Executors.newCachedThreadPool { Thread(it).apply { isDaemon = true } }
    private val timer = ManualTimer()
    private val clock = FakeClock(TestSeed.nowMillis)
    private val feed = Feed()

    @TempDir
    lateinit var dir: Path

    @AfterTest
    fun release() {
        opened.forEach { it.close() }
        io.shutdownNow()
    }

    /** One request for a sync: its delay, the loader it runs on, and [fire], which runs it there. */
    private class Scheduled(
        val delayMillis: Long,
        val loader: ScheduledExecutorService,
        private val task: Runnable,
    ) {
        fun fire() = loader.execute(task)

        /** Holds the loader until the returned latch is counted down. */
        fun hold(): CountDownLatch = CountDownLatch(1).also { latch -> loader.execute { latch.await() } }

        /** Waits until every task queued on the loader before this call has run. */
        fun drain() {
            val latch = CountDownLatch(1)
            loader.execute { latch.countDown() }
            check(latch.await(10, TimeUnit.SECONDS)) { "the loader did not drain" }
        }
    }

    /** Records each scheduled sync, in order; the test fires it. */
    private class ManualTimer : PollTimer {
        private val scheduled = LinkedBlockingQueue<Scheduled>()

        override fun schedule(
            loader: ScheduledExecutorService,
            delayMillis: Long,
            task: Runnable,
        ): Future<*>? {
            if (loader.isShutdown) throw RejectedExecutionException("the loader is shut down")
            scheduled.put(Scheduled(delayMillis, loader, task))
            return null
        }

        /** The next sync scheduled, waiting a bounded time for the loader to ask (never for the delay). */
        fun next(): Scheduled = checkNotNull(scheduled.poll(10, TimeUnit.SECONDS)) { "no sync was scheduled" }

        fun clear() = scheduled.clear()
    }

    private class FakeClock(
        @Volatile var millis: Long,
    ) : Clock {
        override fun now(): Instant = Instant.fromEpochMilliseconds(millis)
    }

    /**
     * The fixture's recorded exchange: a changeset since a cursor gets the whole collection, a merge that changes nothing,
     * so a sync ends `UNCHANGED`. [syncs] counts the `monitor/changes` requests, one per sync that fetched; [fail]
     * answers 503; [hold] holds each sync's first request until counted down, once [entered] says a sync is in it.
     */
    private class Feed : HttpFetcher {
        private val fixture = TestSeed.FixtureFetcher()
        val syncs = AtomicInteger()

        @Volatile var fail = false

        @Volatile var hold: CountDownLatch? = null
        val entered = CountDownLatch(1)

        override fun fetch(request: FetchRequest): FetchResponse {
            if ("/monitor/" in request.url) {
                syncs.incrementAndGet()
                entered.countDown()
                hold?.await()
            }
            if (fail) {
                return FetchResponse
                    .Builder()
                    .status(503)
                    .body(ByteArray(0))
                    .build()
            }
            val url = request.url.substringBefore("&_since=")
            return fixture.fetch(
                FetchRequest
                    .Builder()
                    .url(url)
                    .maxBodyBytes(request.maxBodyBytes)
                    .build(),
            )
        }
    }

    private fun builder(engine: RevocationEngine? = null): Revokt.Builder {
        val builder =
            Revokt
                .builder()
                .channel(CrliteChannel.COMPAT)
                .seed(ScriptedSeed({ TestSeed.bytes }).source)
                .remoteSettings(TestSeed.remoteSettings)
                .http(feed)
                .enforcement(Enforcement.OBSERVE)
                .storage(JvmStorage.directory(dir))
                .ioExecutor(io)
        builder.pollTimer = timer
        builder.clock = clock
        builder.random = Random(seedRandom)
        engine?.let { builder.revocationEngine = it }
        return builder
    }

    private fun open(builder: Revokt.Builder = builder()): Revokt = builder.build().also { opened += it }

    /** The stored `updater.json`'s bytes. */
    private fun updaterBytes(): ByteArray =
        Files.walk(dir).use { paths ->
            Files.readAllBytes(paths.filter { it.fileName.toString() == "updater.json" }.findFirst().get())
        }

    private fun SyncResult?.assert(
        outcome: SyncOutcome,
        stopReason: SyncStopReason? = null,
    ) = assertEquals(outcome to stopReason, this?.outcome to this?.stopReason, "$this")

    /**
     * A first instance whose start task installs the seed and syncs, CRLite `UNCHANGED`, and OneCRL, which a
     * `seedFormat` 1 seed does not carry, and the intermediates and the log list, which no seed carries, `INSTALLED`
     * (onecrl.md §2, spec §7.4, ct-logs.md): the success, now, then closed.
     */
    private fun succeeded(): Long {
        val revokt = open()
        revokt.start()
        val first = revokt.state.value.lastSync
        first.assert(SyncOutcome.INSTALLED)
        assertEquals(setOf(Dataset.ONECRL, Dataset.INTERMEDIATES, Dataset.CT_LOGS), first?.installed?.keys, "$first")
        revokt.close()
        timer.clear()
        return clock.millis
    }

    /** A restart an hour after the success [s]: its start task skips the first sync and schedules the next after the interval. */
    private fun skippedRestart(s: Long): Pair<Revokt, Scheduled> {
        clock.millis = s + hour
        val syncs = feed.syncs.get()
        val revokt = open()
        revokt.start()
        val next = timer.next()
        assertEquals(s + interval + jitters[0] - clock.millis, next.delayMillis)
        assertEquals(syncs, feed.syncs.get(), "the start task fetched nothing")
        assertNull(revokt.state.value.lastSync)
        return revokt to next
    }

    /** A restart an hour after the success [s] whose engine holds the start task's load of the stored live generation. */
    private fun heldRestart(s: Long): HeldRestart {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val engine =
            CountingEngine(onPrepare = {
                entered.countDown()
                release.await()
            })
        clock.millis = s + hour
        val revokt = open(builder(engine).initialDataWaitMillis(0))
        revokt.start()
        check(entered.await(10, TimeUnit.SECONDS)) { "the start task did not load the stored generation" }
        return HeldRestart(revokt, release)
    }

    private class HeldRestart(
        val revokt: Revokt,
        val release: CountDownLatch,
    )

    @Test
    fun `sync, syncAsync and syncBlocking within the interval each fetch and return their SyncResult`() {
        val (revokt, _) = skippedRestart(succeeded())
        val syncs = feed.syncs.get()
        runBlocking { revokt.sync() }.assert(SyncOutcome.UNCHANGED)
        revokt.syncAsync().get(10, TimeUnit.SECONDS).assert(SyncOutcome.UNCHANGED)
        revokt.syncBlocking().assert(SyncOutcome.UNCHANGED)
        assertEquals(syncs + 3, feed.syncs.get())
    }

    @Test
    fun `an explicit sync within the interval that fails is retried 15 min later, and that retry is skipped`() {
        val s = succeeded()
        val (revokt, _) = skippedRestart(s)
        feed.fail = true
        val failed = revokt.syncBlocking()
        failed.assert(SyncOutcome.FAILED, failed.stopReason)
        val retry = timer.next()
        assertEquals(15 * minute, retry.delayMillis)
        val syncs = feed.syncs.get()
        val stored = updaterBytes()
        clock.millis += 15 * minute
        retry.fire()
        // Skipped: nothing fetched or written, and the next sync at the success + POLL_INTERVAL + the next jitter.
        assertEquals(s + interval + jitters[1] - clock.millis, timer.next().delayMillis)
        assertEquals(syncs, feed.syncs.get())
        assertContentEquals(stored, updaterBytes())
        assertSame(failed, revokt.state.value.lastSync, "lastSync unchanged by the skip")
    }

    @Test
    fun `an explicit sync while a scheduled sync that is not due is queued runs that sync once and gets its result`() {
        val (revokt, scheduled) = skippedRestart(succeeded())
        clock.millis += 10 * minute
        val held = scheduled.hold()
        // The scheduled sync is queued on the held loader, then the explicit call.
        scheduled.fire()
        val syncs = feed.syncs.get()
        val explicit = revokt.syncAsync()
        held.countDown()
        explicit.get(10, TimeUnit.SECONDS).assert(SyncOutcome.UNCHANGED)
        assertEquals(interval + jitters[1], timer.next().delayMillis)
        scheduled.drain()
        assertEquals(syncs + 1, feed.syncs.get(), "one sync ran")
    }

    @Test
    fun `an explicit sync that joins the start task's first sync before its gate read lifts the gate`() {
        val s = succeeded()
        val syncs = feed.syncs.get()
        val held = heldRestart(s)
        val joined = held.revokt.syncAsync()
        held.release.countDown()
        joined.get(10, TimeUnit.SECONDS).assert(SyncOutcome.UNCHANGED)
        assertEquals(syncs + 1, feed.syncs.get())
        assertEquals(interval + jitters[0], timer.next().delayMillis)
    }

    @Test
    fun `an explicit sync arriving after the start task's skip runs its own sync`() {
        val (revokt, _) = skippedRestart(succeeded())
        val syncs = feed.syncs.get()
        revokt.syncBlocking().assert(SyncOutcome.UNCHANGED)
        assertEquals(syncs + 1, feed.syncs.get())
    }

    @Test
    fun `syncIfDue within the interval completes with null, fetching and writing nothing, and after it syncs`() {
        val s = succeeded()
        val (revokt, _) = skippedRestart(s)
        val syncs = feed.syncs.get()
        val stored = updaterBytes()
        assertNull(revokt.syncIfDue().get(10, TimeUnit.SECONDS))
        assertEquals(syncs, feed.syncs.get())
        assertContentEquals(stored, updaterBytes())
        assertNull(revokt.state.value.lastSync, "lastSync unchanged")
        clock.millis = s + interval - hour
        val result = assertNotNull(revokt.syncIfDue().get(10, TimeUnit.SECONDS))
        result.assert(SyncOutcome.UNCHANGED)
        assertEquals(syncs + 1, feed.syncs.get())
        assertSame(result, revokt.state.value.lastSync)
    }

    @Test
    fun `syncIfDue while an explicit sync runs gets that sync's SyncResult`() {
        val (revokt, _) = skippedRestart(succeeded())
        val release = CountDownLatch(1)
        feed.hold = release
        val explicit = revokt.syncAsync()
        check(feed.entered.await(10, TimeUnit.SECONDS)) { "the explicit sync did not fetch" }
        val joined = revokt.syncIfDue()
        release.countDown()
        val result = explicit.get(10, TimeUnit.SECONDS)
        result.assert(SyncOutcome.UNCHANGED)
        assertSame(result, joined.get(10, TimeUnit.SECONDS))
    }

    @Test
    fun `syncIfDue that joins the start task's first sync completes with null when the gate skips it`() {
        val s = succeeded()
        val syncs = feed.syncs.get()
        val held = heldRestart(s)
        val joined = held.revokt.syncIfDue()
        held.release.countDown()
        assertNull(joined.get(10, TimeUnit.SECONDS))
        assertEquals(syncs, feed.syncs.get())
        // A later explicit call queues its own sync.
        held.revokt.syncBlocking().assert(SyncOutcome.UNCHANGED)
        assertEquals(syncs + 1, feed.syncs.get())
    }

    @Test
    fun `syncIfDue in CREATED and after close throws IllegalStateException`() {
        val revokt = open()
        assertFailsWith<IllegalStateException> { revokt.syncIfDue() }
        revokt.start()
        revokt.close()
        assertFailsWith<IllegalStateException> { revokt.syncIfDue() }
    }

    @Test
    fun `a syncIfDue sync that close ends first fails with IllegalStateException`() {
        val s = succeeded()
        val (revokt, _) = skippedRestart(s)
        clock.millis = s + interval
        val release = CountDownLatch(1)
        feed.hold = release
        val pending: CompletableFuture<SyncResult?> = revokt.syncIfDue()
        check(feed.entered.await(10, TimeUnit.SECONDS)) { "the sync did not fetch" }
        val closing = io.submit { revokt.close() }
        val error = assertFailsWith<ExecutionException> { pending.get(10, TimeUnit.SECONDS) }
        assertIs<IllegalStateException>(error.cause)
        release.countDown()
        closing.get(10, TimeUnit.SECONDS)
    }
}
