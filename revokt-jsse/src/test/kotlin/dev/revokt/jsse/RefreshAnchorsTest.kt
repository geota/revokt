// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)
@file:Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.LogLevel
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.TrustManagerStatus
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Collections
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource

/**
 * `RevoktTrustManager.refreshAnchors()` and `status()` (spec §4, §5.1 "Anchor snapshot", the walker-reason trigger of
 * trust-managers.md "Caches"): a rebuild on the loader publishes a new snapshot and id whole, so both caches miss; a
 * failed one keeps the snapshot and is counted; rebuilds start at most once per `ANCHOR_REFRESH_MIN_INTERVAL` on the
 * builder's `TimeSource`, never while one is in flight; refresh is disabled after `close()`. The trigger's own rules
 * are `CacheTest`'s (revokt-engine); the weak hold of a queued rebuild is `TrustManagerRegistryTest`'s.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RefreshAnchorsTest {
    private val opened = ArrayList<Revokt>()
    private val releases = ArrayList<CountDownLatch>()
    private val time = TestTimeSource()
    private val logged: MutableList<Pair<LogLevel, String>> = Collections.synchronizedList(ArrayList())

    /** The deferred rebuilds' timer tasks and their delays, run when a test chooses. */
    private val timers: MutableList<Pair<Long, Runnable>> = Collections.synchronizedList(ArrayList())

    /** The anchor-set reads, `start()`'s and the rebuilds' alike. */
    private val reads = AtomicInteger()

    /** The trust store under test: [TestPki]'s CA, which the recording delegate also trusts, until a test changes it. */
    @Volatile
    private var store: () -> List<X509Certificate> = { listOf(TestPki.ca) }

    private val trust = ScriptedTrust { reads.incrementAndGet().let { store() } }

    @AfterTest
    fun closeAll() {
        releases.forEach { it.countDown() }
        opened.forEach { it.close() }
    }

    private fun started(): Revokt {
        val builder =
            bare()
                .enforcement(Enforcement.OBSERVE)
                .revocationEngine(StubEngine())
                .clock(Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC))
                .logger(RevoktLogger { level, message, _ -> logged += level to message })
        builder.platformTrust = trust
        builder.timeSource = time
        builder.refreshTimer = PollTimer { _, delay, task -> null.also { timers += delay to task } }
        return builder.build().also {
            opened += it
            it.start()
        }
    }

    private fun CompletableFuture<Void>.await() {
        get(30, TimeUnit.SECONDS)
    }

    private fun RevoktTrustManager.statusNow(): TrustManagerStatus = assertNotNull(status())

    /** A store whose read on the loader waits for the returned latch, once [reading] has been counted down. */
    private fun heldOnLoader(reading: CountDownLatch): CountDownLatch {
        val release = CountDownLatch(1).also { releases += it }
        val before = store
        store = {
            if (Thread.currentThread().name.startsWith("revokt-loader")) {
                reading.countDown()
                release.await(30, TimeUnit.SECONDS)
            }
            before()
        }
        return release
    }

    @Test
    fun `data-path (h) refreshAnchors() succeeds - the id advances and a cached chain misses both caches`() {
        val revokt = started()
        val tm = revokt.trustManager
        tm.checkServerTrusted(testChain, "UNKNOWN")
        tm.checkServerTrusted(testChain, "UNKNOWN")
        val before = tm.statusNow()
        assertEquals(1, before.verdictCacheHits)
        assertEquals(0, before.pathCacheHits)
        assertEquals(1, before.anchorCount)
        tm.refreshAnchors().await()
        val after = tm.statusNow()
        assertNotEquals(before.anchorSnapshotId, after.anchorSnapshotId, "the new snapshot has a new id")
        assertTrue(checkNotNull(after.anchorSnapshotId) > checkNotNull(before.anchorSnapshotId))
        tm.checkServerTrusted(testChain, "UNKNOWN")
        val next = tm.statusNow()
        assertEquals(1, next.verdictCacheHits, "a verdict-cache miss")
        assertEquals(0, next.pathCacheHits, "a path-cache miss: pathCacheHits unchanged")
        assertTrue(
            logged.any { it.first == LogLevel.DEBUG && "anchorSnapshotId=${after.anchorSnapshotId}" in it.second },
        )
        assertEquals(0, next.anchorRefreshFailures)
        assertNull(next.lastAnchorRefreshFailedAtMillis)
        // revokt.trustManager's snapshot is the evaluator's (spec §4): it walks under the new one too.
        revokt.evaluator.evaluate(
            EvaluationRequest
                .Builder()
                .presented(testChain.map { it.encoded })
                .build(),
        )
        assertTrue("anchorSnapshotId=${after.anchorSnapshotId}" in logged.last { it.first == LogLevel.DEBUG }.second)
    }

    @Test
    fun `walker (u) getAcceptedIssuers() throws during refreshAnchors() - the snapshot is kept, the walk under it`() {
        val revokt = started()
        val tm = revokt.trustManager(TestPki.recordingTrustManager())
        val before = tm.statusNow()
        store = { error("the trust store is unreadable") }
        val failed = assertFailsWith<ExecutionException> { tm.refreshAnchors().await() }
        assertIs<IllegalStateException>(failed.cause, "the rebuild's failure")
        val after = tm.statusNow()
        assertEquals(before.anchorSnapshotId, after.anchorSnapshotId, "the current snapshot is kept")
        assertEquals(1, after.anchorRefreshFailures)
        assertEquals(NOW, after.lastAnchorRefreshFailedAtMillis)
        assertTrue(logged.any { it.first == LogLevel.WARN && "anchor snapshot rebuild failed" in it.second }, "$logged")
        // The walk proceeds under the kept snapshot: FOUND, under its id.
        tm.checkServerTrusted(testChain, "UNKNOWN")
        val debug = logged.last { it.first == LogLevel.DEBUG }.second
        assertTrue("anchorSnapshotId=${before.anchorSnapshotId}" in debug, debug)
        assertTrue(": ${PathStatus.FOUND}:" in debug, debug)
    }

    @Test
    fun `refreshAnchors() calls within ANCHOR_REFRESH_MIN_INTERVAL share one rebuild deferred to its end`() {
        val revokt = started()
        val tm = revokt.trustManager
        val atStart = reads.get()
        tm.refreshAnchors().await()
        val first = tm.statusNow().anchorSnapshotId
        time += 20.seconds
        val second = tm.refreshAnchors()
        val third = tm.refreshAnchors()
        assertEquals(listOf(40_000L), timers.map { it.first }, "one timer, at the interval's end")
        assertTrue(!second.isDone && !third.isDone)
        assertEquals(atStart + 1, reads.get(), "nothing rebuilt yet")
        timers.single().second.run()
        second.await()
        third.await()
        assertEquals(atStart + 2, reads.get(), "one rebuild for both calls")
        assertNotEquals(first, tm.statusNow().anchorSnapshotId)
    }

    @Test
    fun `close() fails a deferred rebuild with closed, and its timer rebuilds nothing`() {
        val revokt = started()
        val tm = revokt.trustManager
        tm.refreshAnchors().await()
        val atClose = reads.get()
        val deferred = tm.refreshAnchors()
        revokt.close()
        val e = assertFailsWith<ExecutionException> { deferred.await() }
        assertEquals("closed", e.cause?.message)
        timers.single().second.run()
        assertEquals(atClose, reads.get(), "nothing rebuilt after close()")
    }

    @Test
    fun `refreshAnchors() while a rebuild is in flight joins it and starts none`() {
        val revokt = started()
        val tm = revokt.trustManager
        val atStart = reads.get()
        val reading = CountDownLatch(1)
        val release = heldOnLoader(reading)
        val first = tm.refreshAnchors()
        assertTrue(reading.await(30, TimeUnit.SECONDS))
        // Past the interval, but the first is still in flight.
        time += 61.seconds
        val second = tm.refreshAnchors()
        release.countDown()
        first.await()
        second.await()
        assertEquals(atStart + 1, reads.get(), "one rebuild")
    }

    @Test
    fun `an UNANCHORED walk schedules one rebuild, which picks up the delegate's new anchors`() {
        // The snapshot holds an unrelated certificate; the platform trusts the CA, so the walk ends UNANCHORED.
        store = { listOf(TestPki.wrongHost.certificate) }
        val revokt = started()
        val tm = revokt.trustManager
        val before = checkNotNull(tm.statusNow().anchorSnapshotId)
        val atStart = reads.get()
        // The user installs the CA: the next rebuild reads it.
        store = { listOf(TestPki.ca) }
        tm.checkServerTrusted(testChain, "UNKNOWN")
        val debug = logged.last { it.first == LogLevel.DEBUG }.second
        assertTrue("walkerReason=UNANCHORED" in debug && "(${PathReason.PLATFORM_ONLY})" in debug, debug)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (tm.statusNow().anchorSnapshotId == before) {
            check(System.nanoTime() < deadline) { "no rebuild was scheduled" }
            Thread.onSpinWait()
        }
        assertEquals(atStart + 1, reads.get())
        tm.checkServerTrusted(testChain, "UNKNOWN")
        assertTrue(": ${PathStatus.FOUND}:" in logged.last { it.first == LogLevel.DEBUG }.second)
        assertEquals(0, tm.statusNow().verdictCacheHits, "the new snapshot id missed the verdict cache")
    }

    @Test
    fun `status() is null while CREATED and after close(), where refreshAnchors() throws`() {
        val builder = bare().enforcement(Enforcement.OBSERVE).revocationEngine(StubEngine())
        builder.platformTrust = trust
        val revokt = builder.build().also { opened += it }
        val tm = revokt.trustManager
        assertNull(tm.status())
        assertFailsWith<IllegalStateException> { tm.refreshAnchors() }
        revokt.start()
        assertNotNull(tm.status())
        revokt.close()
        assertNull(tm.status())
        val e = assertFailsWith<IllegalStateException> { tm.refreshAnchors() }
        assertEquals("closed: refreshAnchors() after close() (spec §5.1)", e.message, "refresh is disabled")
    }

    @Test
    fun `close() fails a rebuild in flight and one queued behind it with closed, and publishes neither`() {
        val revokt = started()
        val tm = revokt.trustManager
        val other = revokt.trustManager(TestPki.recordingTrustManager())
        val before = tm.statusNow().anchorSnapshotId
        val reading = CountDownLatch(1)
        heldOnLoader(reading)
        val inFlight = tm.refreshAnchors()
        assertTrue(reading.await(30, TimeUnit.SECONDS))
        val queued = other.refreshAnchors()
        // close() interrupts the held read and drops the queued task; a thread, so a hang fails the test's timeout.
        thread(name = "refresh-close") { revokt.close() }.join(30_000)
        for (future in listOf(inFlight, queued)) {
            val e = assertFailsWith<ExecutionException> { future.await() }
            assertEquals("closed", e.cause?.message)
        }
        assertEquals(before, tm.anchors?.snapshot?.id, "nothing published after close()")
        assertEquals(
            0,
            tm.refresh.status(tm.anchors, tm.caches, NOW).anchorRefreshFailures,
            "a closed rebuild is no failure",
        )
    }

    private companion object {
        const val NOW = 1_790_000_000_000L
    }
}
