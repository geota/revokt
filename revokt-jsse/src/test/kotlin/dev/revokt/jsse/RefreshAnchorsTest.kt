// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)
@file:Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.

package dev.revokt.jsse

import dev.revokt.DistrustCondition
import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.LogLevel
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.SystemAnchors
import dev.revokt.TrustManagerStatus
import dev.revokt.engine.walker.AnchorSnapshots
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
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource

/**
 * `RevoktTrustManager.refreshAnchors()` and `status()` (spec §4, §5.1 "Anchor snapshot", the walker-reason trigger of
 * trust-managers.md "Anchor refresh"): a rebuild on the loader publishes a new snapshot and id whole, for the next evaluation; a
 * failed one keeps the snapshot and is counted; rebuilds start at most once per `ANCHOR_REFRESH_MIN_INTERVAL` on the
 * builder's `TimeSource`, never while one is in flight; refresh is disabled after `close()`. The trigger's own rules
 * are `FreshEvaluationTest`'s (revokt-engine); the weak hold of a queued rebuild is `TrustManagerRegistryTest`'s.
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

    /** [TestPki]'s CA and another certificate: a changed anchor set. */
    private val changed: () -> List<X509Certificate> = { listOf(TestPki.ca, TestPki.wrongHost.certificate) }

    /**
     * A started instance; with [immediate], a deferred rebuild's timer runs at once on the loader instead of waiting
     * for the test.
     */
    private fun started(immediate: Boolean = false): Revokt {
        val builder =
            bare()
                .enforcement(Enforcement.OBSERVE)
                .revocationEngine(StubEngine())
                .clock(Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC))
                .logger(RevoktLogger { level, message, _ -> logged += level to message })
        builder.platformTrust = trust
        builder.timeSource = time
        builder.refreshTimer =
            PollTimer { loader, delay, task ->
                timers += delay to task
                if (immediate) loader.execute(task)
                null
            }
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
    fun `data-path (h) refreshAnchors() after the anchor set changed - the id advances`() {
        val revokt = started()
        val tm = revokt.trustManager
        tm.checkServerTrusted(testChain, "UNKNOWN")
        tm.checkServerTrusted(testChain, "UNKNOWN")
        val before = tm.statusNow()
        assertEquals(1, before.anchorCount)
        store = changed
        tm.refreshAnchors().await()
        val after = tm.statusNow()
        assertTrue(checkNotNull(after.anchorSnapshotId) > checkNotNull(before.anchorSnapshotId), "a new id")
        assertEquals(2, after.anchorCount)
        tm.checkServerTrusted(testChain, "UNKNOWN")
        val next = tm.statusNow()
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
    fun `refreshAnchors() over an unchanged anchor set keeps the snapshot and its id`() {
        val revokt = started()
        val tm = revokt.trustManager
        tm.checkServerTrusted(testChain, "UNKNOWN")
        val before = tm.statusNow()
        val atStart = reads.get()
        tm.refreshAnchors().await()
        assertEquals(atStart + 1, reads.get(), "the store was read")
        val after = tm.statusNow()
        assertEquals(before.anchorSnapshotId, after.anchorSnapshotId)
        assertEquals(0, after.anchorRefreshFailures)
        tm.checkServerTrusted(testChain, "UNKNOWN")
    }

    @Test
    fun `a rebuild over an unchanged anchor set publishes a change in the roots the platform ships`() {
        val revokt = started()
        val tm = revokt.trustManager
        val before = assertNotNull(tm.anchors)
        trust.system = SystemAnchors.of(listOf(TestPki.wrongHost.certificate), complete = true)
        tm.refreshAnchors().await()
        assertSame(before, tm.anchors, "no policy has a condition")
        val condition =
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"e",""" +
                    """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},"distrusts":"10"}""",
            )
        revokt.shadowPolicy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .distrustWhen(condition)
                .build()
        time += 60.seconds
        tm.refreshAnchors().await()
        assertSame(before, tm.anchors, "both read the same")
        time += 60.seconds
        trust.system = SystemAnchors.of(listOf(TestPki.ca), complete = true)
        tm.refreshAnchors().await()
        val marked = assertNotNull(tm.anchors)
        assertNotEquals(before.snapshot.id, marked.snapshot.id)
        assertTrue(!marked.sameOrigins(before))
        time += 60.seconds
        tm.refreshAnchors().await()
        assertSame(marked, tm.anchors, "nothing changed")
    }

    @Test
    fun `M2 a rebuild over an unchanged anchor set keeps the published preload set, the snapshot and its id`() {
        val revokt = started()
        val tm = revokt.trustManager
        revokt.installPreload("1800000000000", listOf(TestPki.ca))
        val held = assertNotNull(tm.anchors)
        tm.refreshAnchors().await()
        assertSame(held, tm.anchors, "the current snapshot and id stay")
        assertEquals("1800000000000", tm.preloadGenerationId)
    }

    @Test
    fun `M2 a rebuild over a changed anchor set keeps the published preload set under a new id`() {
        val revokt = started()
        val tm = revokt.trustManager
        revokt.installPreload("1800000000000", listOf(TestPki.ca))
        val before = tm.statusNow()
        store = changed
        tm.refreshAnchors().await()
        val after = tm.statusNow()
        assertNotEquals(before.anchorSnapshotId, after.anchorSnapshotId)
        assertEquals(2, after.anchorCount)
        assertEquals("1800000000000", tm.preloadGenerationId)
        assertSame(tm.anchors, revokt.indexed, "the evaluator's index is the default trust manager's")
    }

    @Test
    fun `M2 a rebuild keeps the id only when the preloadGenerationId is unchanged too`() {
        val revokt = started()
        val tm = revokt.trustManager
        revokt.installPreload("1800000000000", listOf(TestPki.ca))
        val before = tm.statusNow()
        // This index made to hold no set while one is published: the anchors are unchanged, the set is not.
        checkNotNull(revokt.loader)
            .submit { tm.anchors = AnchorSnapshots.withPreload(checkNotNull(tm.anchors), null) }
            .get(30, TimeUnit.SECONDS)
        val stale = tm.statusNow()
        assertNull(tm.preloadGenerationId)
        tm.refreshAnchors().await()
        val after = tm.statusNow()
        assertNotEquals(stale.anchorSnapshotId, after.anchorSnapshotId)
        assertNotEquals(before.anchorSnapshotId, after.anchorSnapshotId)
        assertEquals(before.anchorCount, after.anchorCount)
        assertEquals("1800000000000", tm.preloadGenerationId)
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
        store = changed
        timers.single().second.run()
        second.await()
        third.await()
        assertEquals(atStart + 2, reads.get(), "one rebuild for both calls")
        assertNotEquals(first, tm.statusNow().anchorSnapshotId)
    }

    @Test
    fun `close() during a rebuild in flight with a deferred waiter completes both futures with closed`() {
        val revokt = started()
        val tm = revokt.trustManager
        val reading = CountDownLatch(1)
        heldOnLoader(reading)
        val inFlight = tm.refreshAnchors()
        assertTrue(reading.await(30, TimeUnit.SECONDS), "the rebuild is in flight, reading the store")
        val deferred = tm.refreshAnchors()
        thread(name = "refresh-close-waiter") { revokt.close() }.join(30_000)
        for (future in listOf(inFlight, deferred)) {
            val e = assertFailsWith<ExecutionException> { future.await() }
            assertEquals("closed", e.cause?.message)
        }
    }

    @Test
    fun `close() fails a rebuild deferred behind one the loader's stop drops`() {
        val revokt = started()
        val holder = revokt.trustManager(TestPki.recordingTrustManager())
        val tm = revokt.trustManager
        val reading = CountDownLatch(1)
        heldOnLoader(reading)
        // The holder's rebuild holds the loader, so tm's rebuild stays queued, and tm's second call is deferred
        // behind it: only close()'s sweep of the registered futures can end that one once the stop drops the first.
        holder.refreshAnchors()
        assertTrue(reading.await(30, TimeUnit.SECONDS))
        val queued = tm.refreshAnchors()
        val deferred = tm.refreshAnchors()
        thread(name = "refresh-close-deferred") { revokt.close() }.join(30_000)
        for (future in listOf(queued, deferred)) {
            val e = assertFailsWith<ExecutionException> { future.await() }
            assertEquals("closed", e.cause?.message)
        }
        assertEquals(emptyList(), timers, "the deferred rebuild waited for the queued one; no timer was set")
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
    fun `refreshAnchors() while a rebuild is in flight gets a deferred rebuild, which reads the store again`() {
        val revokt = started()
        val tm = revokt.trustManager
        val atStart = reads.get()
        val reading = CountDownLatch(1)
        val release = heldOnLoader(reading)
        val first = tm.refreshAnchors()
        assertTrue(reading.await(30, TimeUnit.SECONDS), "the first rebuild has read the store")
        // The app reloads its store now: the rebuild in flight read it before, so this call must not get that one.
        val second = tm.refreshAnchors()
        val third = tm.refreshAnchors()
        store = changed
        release.countDown()
        first.await()
        assertTrue(!second.isDone && !third.isDone)
        assertEquals(listOf(60_000L), timers.map { it.first }, "timed once the first ended, at the interval's end")
        timers.single().second.run()
        second.await()
        third.await()
        assertEquals(atStart + 2, reads.get(), "one more rebuild for both calls")
        assertEquals(2, tm.statusNow().anchorCount, "the deferred rebuild read the reloaded store")
    }

    @Test
    fun `an UNANCHORED walk schedules one rebuild, which picks up the delegate's new anchors`() {
        // The snapshot holds an unrelated certificate; the platform trusts the CA, so the walk ends UNANCHORED.
        store = { listOf(TestPki.wrongHost.certificate) }
        val revokt = started(immediate = true)
        val tm = revokt.trustManager
        val before = checkNotNull(tm.statusNow().anchorSnapshotId)
        val atStart = reads.get()
        // The user installs the CA: the next rebuild reads it.
        store = { listOf(TestPki.ca) }
        tm.checkServerTrusted(testChain, "UNKNOWN")
        val debug = logged.last { it.first == LogLevel.DEBUG }.second
        assertTrue("walkerReason=UNANCHORED" in debug && "(${PathReason.PLATFORM_ONLY})" in debug, debug)
        // A call now gets a deferred rebuild behind the trigger's (its timer runs at once), so awaiting it also waits
        // for the trigger's rebuild to end; without the trigger's, the call would start one itself and set no timer.
        tm.refreshAnchors().await()
        assertEquals(1, timers.size, "the call was deferred: the trigger had started a rebuild")
        assertEquals(atStart + 2, reads.get())
        assertNotEquals(before, tm.statusNow().anchorSnapshotId)
        tm.checkServerTrusted(testChain, "UNKNOWN")
        assertTrue(": ${PathStatus.FOUND}:" in logged.last { it.first == LogLevel.DEBUG }.second)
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
            tm.refresh.status(tm.anchors, NOW).anchorRefreshFailures,
            "a closed rebuild is no failure",
        )
    }

    private companion object {
        const val NOW = 1_790_000_000_000L
    }
}
