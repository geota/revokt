// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.Outcome
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktCounters
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.UnevaluatedReason
import dev.revokt.jsse.fetch.TestPki
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Timeout
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLEngine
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
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TestTimeSource
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * The readiness future and flow step 0 (spec §4 `awaitReady`, `readyFuture`; §5.1 flow step 0, "Readiness", the
 * overload table): the `ReadinessTest` row of `test-plan.md` and the readiness rows of data-path fixture (h). No
 * revokt-jsse test installs data, so "the data is ready" here is the start task's end, which clears `pending`, and
 * `ready` is a policy that requires no dataset.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ReadinessTest {
    private val opened = ArrayList<Revokt>()

    /** Latches the tests hold the loader on, released after each test so close() never waits on them. */
    private val holds = ArrayList<CountDownLatch>()

    @AfterTest
    fun closeAll() {
        holds.forEach { it.countDown() }
        opened.forEach { it.close() }
    }

    private val chain: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate, TestPki.ca)

    /**
     * `needsData` through `NO_ISSUER` (spec §5.1 flow step 0), with `NO_DATA` allowed, so `ENFORCE` is not the sole-seed
     * configuration and the seed loads on the loader.
     */
    private val noIssuerRejects: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .rule(Rule.NO_DATA, Outcome.ALLOW)
            .rule(Rule.NO_ISSUER, Outcome.REJECT)
            .build()

    /**
     * A seed whose load on the loader counts down [entered], then waits for [held], a hold the test releases, then is
     * unreadable (header only).
     */
    private data class HeldSeed(
        val seed: ScriptedSeed,
        val held: CountDownLatch,
        val entered: CountDownLatch,
    )

    private fun heldSeed(): HeldSeed {
        val held = CountDownLatch(1).also { holds += it }
        val entered = CountDownLatch(1)
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (Thread.currentThread().name.startsWith("revokt-loader")) {
                    entered.countDown()
                    held.await(30, TimeUnit.SECONDS)
                }
            }
        return HeldSeed(seed, held, entered)
    }

    /**
     * Waits until the start task holds the seed on the loader, within a bound. Until it runs, the task sits in the
     * loader's queue, where a `close()` drops it: `pending` is then never cleared.
     */
    private fun HeldSeed.awaitEntered() = check(entered.await(10, TimeUnit.SECONDS)) { "the start task did not run" }

    private fun builder(
        enforcement: Enforcement = Enforcement.OBSERVE,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        initialDataWaitMillis: Long = 30_000,
    ): Revokt.Builder =
        bare().enforcement(enforcement).policy(policy).initialDataWaitMillis(initialDataWaitMillis).also {
            it.platformTrust = ReadinessTrust()
            it.revocationEngine(StubEngine())
        }

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    /**
     * [start] on its own thread, which joins the start task up to `initialDataWait`; returns once the instance is `STARTED`,
     * so a handshake on the caller's thread runs during that join.
     */
    private fun Revokt.startInBackground(): Thread {
        val starter = thread(name = "readiness-start") { start() }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (lifecycleNow != RevoktLifecycle.STARTED) {
            check(System.nanoTime() < deadline) { "start() did not flip" }
            Thread.sleep(1)
        }
        return starter
    }

    /** The waiting `Socket` overload, with no socket (the delegate accepts null). */
    private fun Revokt.socketCheck() = trustManager.checkServerTrusted(chain, "UNKNOWN", null as Socket?)

    /** [block] on its own thread, with what it threw and whether its interrupt flag was set when it returned. */
    private class Handshake(
        block: () -> Unit,
    ) {
        val failure = AtomicReference<Throwable?>()
        val interrupted = AtomicReference<Boolean?>()
        val thread: Thread =
            thread(name = "readiness-handshake") {
                try {
                    block()
                } catch (
                    @Suppress("TooGenericExceptionCaught") t: Throwable,
                ) {
                    failure.set(t)
                }
                interrupted.set(Thread.currentThread().isInterrupted)
            }

        /** Joins the thread within a bound; true once it has returned. */
        fun ended(): Boolean {
            thread.join(10_000)
            return !thread.isAlive
        }
    }

    /**
     * Waits until [t] blocks in flow step 0's wait, within a bound: it is in flight on the handshake gate, so past flow
     * step 1 and past [Revokt.trustManager]'s factory lock, and blocked, which between the gate and step 2 only step 0's
     * `get` does. A blocked thread alone may be parked on that lock while `start()` still holds it, before its
     * lifecycle read.
     */
    private fun Revokt.awaitBlocked(t: Thread) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (handshakeGate.inFlight() == 0 ||
            (t.state != Thread.State.TIMED_WAITING && t.state != Thread.State.WAITING)
        ) {
            check(t.isAlive) { "the handshake returned without waiting" }
            check(System.nanoTime() < deadline) { "the handshake did not wait" }
            Thread.sleep(1)
        }
    }

    private fun RevoktCounters.waits() =
        Triple(dataWaits, dataWaitTimeouts, evaluationsWhilePending.getValue(Dataset.CRLITE))

    @Test
    fun `ReadinessTest no wait under OFF or with needsData false`() {
        val cases =
            listOf(
                Enforcement.OFF to RevoktPolicy.DEFAULT,
                Enforcement.OBSERVE to noneRequired,
                Enforcement.OBSERVE to
                    RevoktPolicy.DEFAULT
                        .newBuilder()
                        .rule(Rule.NO_DATA, Outcome.ALLOW)
                        .build(),
            )
        for ((enforcement, policy) in cases) {
            val (seed, held) = heldSeed()
            val revokt = builder(enforcement, policy).seed(seed.source).open()
            val starter = revokt.startInBackground()
            // The start task holds the seed: the data is pending, and a wait under needsData would last 30 s.
            revokt.socketCheck()
            revokt.trustManager.checkServerTrusted(chain, "UNKNOWN", "localhost")
            val counters = revokt.counters()
            assertEquals(0, counters.dataWaits, "$enforcement $policy")
            if (enforcement == Enforcement.OFF) {
                assertEquals(2, counters.unevaluated.getValue(UnevaluatedReason.OFF))
            } else {
                assertEquals(2, counters.evaluations)
            }
            held.countDown()
            starter.join()
        }
    }

    @Test
    fun `ReadinessTest under needsData a socket handshake waits until the start task ends, OBSERVE as ENFORCE`() {
        // needsData through NO_ISSUER under both enforcements, and through NO_DATA (DEFAULT; OBSERVE, since ENFORCE
        // would load the seed inside start()).
        val cases =
            listOf(
                Enforcement.ENFORCE to noIssuerRejects,
                Enforcement.OBSERVE to noIssuerRejects,
                Enforcement.OBSERVE to RevoktPolicy.DEFAULT,
            )
        for ((enforcement, policy) in cases) {
            val (seed, held) = heldSeed()
            val revokt = builder(enforcement, policy).seed(seed.source).open()
            val starter = revokt.startInBackground()
            val handshake = Handshake { revokt.socketCheck() }
            revokt.awaitBlocked(handshake.thread)
            assertEquals(0, revokt.counters().evaluations, "$enforcement: no verdict while it waits")
            held.countDown()
            assertTrue(handshake.ended())
            assertNull(handshake.failure.get(), "$enforcement: accepted")
            val counters = revokt.counters()
            assertEquals(1, counters.evaluations)
            // The verdict reads the snapshot that ended pending (spec §5.1 "Readiness"): not pending-allowed.
            assertEquals(Triple(1L, 0L, 0L), counters.waits(), "$enforcement")
            assertTrue(counters.dataWaitNanosTotal > 0)
            // Once the data is ready, a handshake does not wait.
            revokt.socketCheck()
            assertEquals(1, revokt.counters().dataWaits)
            starter.join()
        }
    }

    @Test
    fun `ReadinessTest a policy requiring nothing in CREATED, replaced before start, leaves step 0 waiting for data`() {
        val (seed, held) = heldSeed()
        val revokt = builder(policy = noIssuerRejects).seed(seed.source).open()
        // In CREATED each setter publishes; the readiness future is STARTED's, so neither completes it.
        revokt.policy = noneRequired
        revokt.policy = noIssuerRejects
        val starter = revokt.startInBackground()
        val handshake = Handshake { revokt.socketCheck() }
        revokt.awaitBlocked(handshake.thread)
        held.countDown()
        assertTrue(handshake.ended())
        assertEquals(Triple(1L, 0L, 0L), revokt.counters().waits())
        starter.join()
    }

    @Test
    fun `ReadinessTest a policy requiring nothing at start, then DEFAULT while the seed is held, still waits`() {
        val (seed, held) = heldSeed()
        val revokt = builder(policy = noneRequired).seed(seed.source).open()
        val starter = revokt.startInBackground()
        // start()'s publish under a policy requiring nothing leaves dataReady incomplete: CRLITE is still pending.
        revokt.policy = RevoktPolicy.DEFAULT
        val handshake = Handshake { revokt.socketCheck() }
        revokt.awaitBlocked(handshake.thread)
        held.countDown()
        assertTrue(handshake.ended())
        assertNull(handshake.failure.get())
        assertEquals(Triple(1L, 0L, 0L), revokt.counters().waits(), "a wait, then a verdict on the settled snapshot")
        starter.join()
    }

    @Test
    fun `ReadinessTest dataDeadline is written before the flip to STARTED`() {
        val seen = ArrayList<RevoktLifecycle>()
        var instance: Revokt? = null
        val time = TestTimeSource()
        // A mark whose deadline arithmetic records the lifecycle: dataDeadline = mark + initialDataWait.
        val recording =
            object : TimeSource {
                override fun markNow(): TimeMark {
                    val mark = time.markNow()
                    return object : TimeMark {
                        override fun elapsedNow(): Duration = mark.elapsedNow()

                        override fun plus(duration: Duration): TimeMark {
                            instance?.let { seen += it.lifecycleNow }
                            return mark + duration
                        }
                    }
                }
            }
        val revokt =
            builder(policy = noneRequired)
                .also { it.timeSource = recording }
                .open()
                .also { instance = it }
        revokt.start()
        assertEquals(listOf(RevoktLifecycle.CREATED), seen, "a handshake that reads STARTED finds the deadline")
    }

    @Test
    fun `ReadinessTest a waiting handshake evaluates under the policy and shadow pairs it read at step 0`() {
        val (seed, held) = heldSeed()
        val revokt = builder(policy = noIssuerRejects).seed(seed.source).open()
        val events = java.util.Collections.synchronizedList(ArrayList<RevoktEvent>())
        revokt.addListener(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    events += event
                }
            },
        ) { task -> task.run() }
        val starter = revokt.startInBackground()
        val handshake = Handshake { revokt.socketCheck() }
        revokt.awaitBlocked(handshake.thread)
        // Both setters publish while the handshake waits: it keeps the pairs it read before the wait.
        revokt.policy = noIssuerRejects
        revokt.shadowPolicy = RevoktPolicy.STRICT
        held.countDown()
        assertTrue(handshake.ended())
        assertNull(handshake.failure.get())
        val event = events.single()
        assertEquals(0, event.policyEpoch, "the policy pair read at step 0")
        assertNull(event.shadowVerdict, "the shadow pair read beside it, unset then")
        // The next handshake reads the new pairs.
        revokt.socketCheck()
        assertEquals(1, events.last().policyEpoch)
        assertNotNull(events.last().shadowVerdict)
        starter.join()
    }

    @Test
    fun `ReadinessTest the 3-arg host overload waits as the socket overload does`() {
        val (seed, held) = heldSeed()
        val revokt = builder(policy = noIssuerRejects).seed(seed.source).open()
        val starter = revokt.startInBackground()
        val handshake = Handshake { revokt.trustManager.checkServerTrusted(chain, "UNKNOWN", "localhost") }
        revokt.awaitBlocked(handshake.thread)
        held.countDown()
        assertTrue(handshake.ended())
        assertNull(handshake.failure.get())
        assertEquals(Triple(1L, 0L, 0L), revokt.counters().waits())
        starter.join()
    }

    @Test
    fun `ReadinessTest the SSLEngine and 2-arg overloads never wait, and their pending verdicts are counted`() {
        val (seed, held) = heldSeed()
        val revokt = builder(policy = noIssuerRejects).seed(seed.source).open()
        val starter = revokt.startInBackground()
        revokt.trustManager.checkServerTrusted(chain, "UNKNOWN")
        // evaluationsWhilePending counts each evaluation (spec §4).
        revokt.trustManager.checkServerTrusted(chain, "UNKNOWN", null as SSLEngine?)
        val counters = revokt.counters()
        assertEquals(2, counters.evaluations)
        assertEquals(Triple(0L, 0L, 2L), counters.waits(), "no wait, two verdicts while CRLITE was pending")
        held.countDown()
        starter.join()
    }

    @Test
    fun `ReadinessTest with no seed and the first sync's fetch held on the loader it proceeds at dataDeadline`() {
        val feed = HeldFeed().also { holds += it.release }
        val revokt =
            builder(policy = noIssuerRejects, initialDataWaitMillis = 2_000)
                .remoteSettings(remoteSettings())
                .http(feed)
                .also { it.pollTimer = PollTimer { _, _, _ -> null } }
                .open()
        val starter = revokt.startInBackground()
        assertTrue(feed.entered.await(10, TimeUnit.SECONDS))
        val started = System.nanoTime()
        revokt.socketCheck()
        val waited = System.nanoTime() - started
        val counters = revokt.counters()
        assertEquals(Triple(1L, 1L, 1L), counters.waits(), "a timeout, then a verdict while CRLITE was pending")
        assertTrue(waited < TimeUnit.SECONDS.toNanos(10), "bounded by dataDeadline, not the held fetch")
        // The start() join ended at dataDeadline too, with the fetch still held.
        starter.join(10_000)
        assertFalse(starter.isAlive)
        assertTrue(feed.release.count > 0, "the fetch is still held")
    }

    @Test
    fun `ReadinessTest a handshake after dataDeadline does not wait`() {
        val time = TestTimeSource()
        val (seed, held) = heldSeed()
        val revokt =
            builder(policy = noIssuerRejects)
                .seed(seed.source)
                .also { it.timeSource = time }
                .open()
        val starter = revokt.startInBackground()
        time += 30_000.milliseconds
        revokt.socketCheck()
        assertEquals(Triple(0L, 0L, 1L), revokt.counters().waits(), "no wait; a pending-allowed verdict")
        held.countDown()
        starter.join()
    }

    @Test
    fun `ReadinessTest an interrupted handshake thread gets CertificateException(interrupted) with no verdict`() {
        val (seed, held) = heldSeed()
        val revokt = builder(policy = noIssuerRejects).seed(seed.source).open()
        val starter = revokt.startInBackground()
        val handshake = Handshake { revokt.socketCheck() }
        revokt.awaitBlocked(handshake.thread)
        handshake.thread.interrupt()
        assertTrue(handshake.ended())
        val e = assertIs<CertificateException>(handshake.failure.get())
        assertEquals("interrupted", e.message)
        assertEquals(true, handshake.interrupted.get(), "the interrupt flag is restored")
        val counters = revokt.counters()
        assertEquals(0, counters.evaluations, "no verdict")
        assertEquals(1, counters.dataWaits)
        assertEquals(0, counters.dataWaitTimeouts)
        held.countDown()
        starter.join()
    }

    @Test
    fun `ReadinessTest a handshake waiting at step 0 when close runs proceeds without an exception from the wait`() {
        val held = heldSeed()
        val revokt = builder(policy = noIssuerRejects).seed(held.seed.source).open()
        val starter = revokt.startInBackground()
        held.awaitEntered()
        val handshake = Handshake { revokt.socketCheck() }
        revokt.awaitBlocked(handshake.thread)
        // close() stops the loader, which interrupts the held seed, then completes the readiness future.
        revokt.close()
        assertTrue(handshake.ended())
        assertNull(handshake.failure.get(), "the wait ends without an exception, and OBSERVE returns")
        assertEquals(false, handshake.interrupted.get())
        starter.join()
    }

    @Test
    fun `ReadinessTest a step-0 waiter under ENFORCE that close wakes is drained before the counters freeze`() {
        // Started under OBSERVE (so the seed loads on the loader, held pending), then ENFORCE while pending, which is
        // accepted: the sole-seed configuration, built directly, would load the seed inside start() instead.
        val held = heldSeed()
        val revokt = builder().seed(held.seed.source).open()
        assertEquals(Outcome.REJECT, RevoktPolicy.DEFAULT.outcome(Rule.NO_DATA))
        val starter = revokt.startInBackground()
        // The start task holds the seed before close(), so this is the seed-load window (the tests below cover the
        // others, without the park).
        held.awaitEntered()
        revokt.enforcement = Enforcement.ENFORCE
        // Once close() has woken it, the waiter parks after step 0 until close() is in its drain (or, without a drain,
        // has returned). The loader has stopped by then, and its start task, interrupted, ended by clearing pending.
        val drained = CountDownLatch(1)
        revokt.handshakeGate.probe = { point ->
            when (point) {
                HandshakeGate.Point.DRAIN_WAITS -> drained.countDown()
                HandshakeGate.Point.AFTER_STEP_0 -> drained.await(30, TimeUnit.SECONDS)
                HandshakeGate.Point.LIFECYCLE_READ -> Unit
            }
        }
        val handshake = Handshake { revokt.socketCheck() }
        revokt.awaitBlocked(handshake.thread)
        revokt.close()
        drained.countDown()
        assertTrue(handshake.ended())
        // No data and no longer pending: NO_DATA rejects, fail-closed, whatever the order.
        val e = handshake.failure.get()
        assertTrue(e is RevoktCertificateException && e.verdict?.rejectingRule == Rule.NO_DATA, "$e")
        // Drained, so counted before close() froze the counters.
        assertEquals(1, revokt.counters().rejects.getValue(Rule.NO_DATA))
        starter.join()
    }

    @Test
    fun `ReadinessTest a consumer cancel on one readyFuture leaves another pending`() {
        val revokt = builder(policy = noneRequired).open()
        val first = revokt.readyFuture()
        val second = revokt.readyFuture()
        assertTrue(first.cancel(true))
        assertFalse(second.isDone, "not ready in CREATED")
        revokt.start()
        assertNull(second.get(10, TimeUnit.SECONDS), "ready once started under a policy that requires nothing")
        assertTrue(first.isCancelled)
        // A fresh future per call: one taken after ready is complete at once (on the I/O executor).
        assertNull(revokt.readyFuture().get(10, TimeUnit.SECONDS))
        assertNull(revokt.trustManager.readyFuture().get(10, TimeUnit.SECONDS))
        runBlocking { withTimeout(10_000) { revokt.awaitReady() } }
    }

    @Test
    fun `ReadinessTest readyFuture completes on the I-O executor, never on the loader`() {
        val revokt = builder(policy = noneRequired).open()
        val on = CompletableFuture<Thread>()
        revokt.readyFuture().thenRun { on.complete(Thread.currentThread()) }
        revokt.start()
        val thread = on.get(10, TimeUnit.SECONDS)
        assertFalse(thread.name.startsWith("revokt-loader"), thread.name)
    }

    @Test
    fun `data-path (h) close before ready fails readyFuture with an ISE and awaitReady with CancellationException`() {
        for (started in listOf(false, true)) {
            val (seed, held) = heldSeed()
            val revokt = builder().seed(seed.source).initialDataWaitMillis(0).open()
            val pending = revokt.readyFuture()
            val viaTrustManager = revokt.trustManager.readyFuture()
            if (started) revokt.start()
            assertFalse(pending.isDone, "not ready: DEFAULT requires CRLITE, which the held seed has not loaded")
            revokt.close()
            for (future in listOf(pending, viaTrustManager, revokt.readyFuture())) {
                val e = assertFailsWith<ExecutionException> { future.get(10, TimeUnit.SECONDS) }
                val cause = assertIs<IllegalStateException>(e.cause)
                assertEquals("closed", cause.message)
            }
            assertFailsWith<CancellationException> { runBlocking { revokt.awaitReady() } }
            assertFailsWith<CancellationException> { runBlocking { revokt.trustManager.awaitReady() } }
            held.countDown()
        }
    }

    @Test
    @Suppress("InjectDispatcher") // Observe every publication inline, including one overwritten by close().
    fun `a sync publishing across close cannot become ready under a policy installed after the flip`() {
        val revokt = builder().seed(ScriptedSeed({ headerSeed() }).source).open()
        revokt.start()
        val pending = revokt.readyFuture()
        assertFalse(pending.isDone, "DEFAULT still requires CRLite")

        val startedAfterClose = CountDownLatch(1)
        val collector =
            CoroutineScope(Dispatchers.Unconfined).launch {
                revokt.state.collect { state ->
                    if (revokt.isClosed && state.lifecycle == RevoktLifecycle.STARTED) startedAfterClose.countDown()
                }
            }
        val sync = InterruptHold()
        val setterPublishing = CountDownLatch(1)
        val releaseSetter = CountDownLatch(1)
        revokt.publicationProbe = {
            if (Thread.currentThread() === revokt.loaderThread && sync.entered.count > 0) {
                try {
                    sync.hold()
                } catch (
                    @Suppress("SwallowedException") e: InterruptedException,
                ) {
                    Thread.currentThread().interrupt()
                }
            } else if (Thread.currentThread() !== revokt.loaderThread && setterPublishing.count > 0) {
                setterPublishing.countDown()
                releaseSetter.await(30, TimeUnit.SECONDS)
            }
        }
        try {
            revokt.syncAsync()
            assertTrue(sync.entered.await(10, TimeUnit.SECONDS), "sync reached publication in STARTED")
            val closer = CompletableFuture.runAsync { revokt.close() }
            assertTrue(sync.interrupted.await(10, TimeUnit.SECONDS), "close flipped and is stopping the loader")
            assertTrue(revokt.isClosed)
            val setter = CompletableFuture.runAsync { revokt.policy = noneRequired }
            assertTrue(setterPublishing.await(10, TimeUnit.SECONDS), "policy installed before the setter publishes")
            assertSame(noneRequired, revokt.policy)
            sync.release.countDown()

            val failure = assertFailsWith<ExecutionException> { pending.get(10, TimeUnit.SECONDS) }
            assertEquals("closed", assertIs<IllegalStateException>(failure.cause).message)
            closer.get(10, TimeUnit.SECONDS)
            assertEquals(1L, startedAfterClose.count, "no STARTED state was published after the close flip")
            releaseSetter.countDown()
            setter.get(10, TimeUnit.SECONDS)
        } finally {
            revokt.publicationProbe = null
            sync.release.countDown()
            releaseSetter.countDown()
            collector.cancel()
        }
    }

    @Test
    fun `data-path (h) a readyFuture that completed before close stays completed`() {
        val revokt = builder(policy = noneRequired).open()
        val future = revokt.readyFuture()
        revokt.start()
        assertNull(future.get(10, TimeUnit.SECONDS))
        revokt.close()
        assertNull(revokt.readyFuture().get(10, TimeUnit.SECONDS), "ready first: close() fails nothing")
    }

    @Test
    fun `data-path (h) a trust manager made before start has its snapshot then, and waits the rest of the time`() {
        val time = TestTimeSource()
        val (seed, held) = heldSeed()
        val revokt =
            builder(policy = noIssuerRejects, initialDataWaitMillis = 400)
                .seed(seed.source)
                .also { it.timeSource = time }
                .open()
        val manager = revokt.trustManager
        assertNull(manager.anchors, "no snapshot in CREATED")
        // start() joins the held start task up to initialDataWait from the flip (real time here: the fake source stands still).
        revokt.start()
        assertNotNull(manager.anchors, "the snapshot is in place when start() returns")
        assertSame(manager, revokt.trustManager)
        // Half of initialDataWait has passed on the instance's time source: the handshake waits the rest, then proceeds.
        time += 200.milliseconds
        val started = System.nanoTime()
        manager.checkServerTrusted(chain, "UNKNOWN", null as Socket?)
        val waited = System.nanoTime() - started
        assertEquals(Triple(1L, 1L, 1L), revokt.counters().waits(), "a wait for data only, ended by dataDeadline")
        assertTrue(waited >= TimeUnit.MILLISECONDS.toNanos(150), "waited what remained: $waited ns")
        // Under a policy without needsData the same instance does not wait.
        revokt.policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NO_DATA, Outcome.ALLOW)
                .build()
        manager.checkServerTrusted(chain, "UNKNOWN", null as Socket?)
        assertEquals(1, revokt.counters().dataWaits)
        held.countDown()
    }

    @Test
    fun `ReadinessTest close before the start task ran wakes a step-0 waiter under ENFORCE to NO_DATA`() {
        val seed = heldSeed()
        val waiter = AtomicReference<Handshake>()
        val revokt =
            builder()
                .seed(seed.seed.source)
                .also {
                    // The loader thread takes no task until close() has shut the loader down, which drops the start
                    // task unrun: pending stays as built. Then a waiter woken early gets the time to evaluate.
                    it.loaderProbe = { pool ->
                        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
                        while (!pool.isShutdown && System.nanoTime() < deadline) Thread.sleep(1)
                        waiter.get()?.thread?.join(WAKE_GRACE_MILLIS)
                    }
                }.open()
        val starter = revokt.startInBackground()
        // ENFORCE while pending is accepted; built with it, start() would load the seed itself (the sole-seed case).
        revokt.enforcement = Enforcement.ENFORCE
        val handshake = Handshake { revokt.socketCheck() }.also(waiter::set)
        revokt.awaitBlocked(handshake.thread)
        revokt.close()
        assertTrue(handshake.ended())
        assertEquals(1, seed.entered.count, "the start task never ran")
        assertNoData(revokt, handshake)
        starter.join()
    }

    @Test
    fun `ReadinessTest close during the seed load wakes a step-0 waiter under ENFORCE to NO_DATA`() {
        val hold = InterruptHold().also { holds += it.release }
        val seed = ScriptedSeed({ headerSeed() }) { if (onLoader()) hold.hold() }
        val revokt = builder().seed(seed.source).open()
        val starter = revokt.startInBackground()
        closeOverHeldLoader(revokt, hold)
        starter.join()
    }

    @Test
    @Suppress("InjectDispatcher") // Injected into the builder, so the fetch runs on the loader.
    fun `ReadinessTest close during the first sync wakes a step-0 waiter under ENFORCE to NO_DATA`() {
        val hold = InterruptHold().also { holds += it.release }
        // The seed only so that ENFORCE validates; unreadable, it loads nothing before the first sync.
        val revokt =
            builder()
                .seed(ScriptedSeed({ headerSeed() }).source)
                .remoteSettings(remoteSettings())
                .http(
                    // Inline on the loader (Dispatchers.Unconfined below), so close()'s interrupt reaches the fetch.
                    HttpFetcher {
                        hold.hold()
                        error("unreachable: the hold ends by its interrupt")
                    },
                ).also {
                    it.ioDispatcher = Dispatchers.Unconfined
                    it.pollTimer = PollTimer { _, _, _ -> null }
                }.open()
        val starter = revokt.startInBackground()
        closeOverHeldLoader(revokt, hold)
        starter.join()
    }

    @Test
    fun `ReadinessTest close over a loader ignoring its interrupt leaves a waiter bounded by dataDeadline`() {
        val entered = CountDownLatch(1)
        val interrupted = CountDownLatch(1)
        val release = CountDownLatch(1).also { holds += it }
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (onLoader()) {
                    entered.countDown()
                    // Ignores close()'s interrupt until released, then keeps it.
                    var flag = false
                    while (release.count > 0) {
                        try {
                            release.await(30, TimeUnit.SECONDS)
                        } catch (
                            @Suppress("SwallowedException") e: InterruptedException,
                        ) {
                            flag = true
                            interrupted.countDown()
                        }
                    }
                    if (flag) Thread.currentThread().interrupt()
                }
            }
        val time = TestTimeSource()
        val revokt =
            builder(initialDataWaitMillis = 2_000)
                .seed(seed.source)
                .also { it.timeSource = time }
                .open()
        val starter = revokt.startInBackground()
        assertTrue(entered.await(10, TimeUnit.SECONDS))
        revokt.enforcement = Enforcement.ENFORCE
        val handshake = Handshake { revokt.socketCheck() }
        revokt.awaitBlocked(handshake.thread)
        val closer = thread(name = "readiness-close") { revokt.close() }
        assertTrue(interrupted.await(10, TimeUnit.SECONDS), "close() is stopping the loader")
        // close() waits for the loader, never for the waiter, whose own bound ends its wait: the pending allow that
        // dataDeadline gives (spec §5.1 "Readiness").
        assertTrue(handshake.ended())
        assertNull(handshake.failure.get())
        assertTrue(closer.isAlive, "close() still waits for the loader")
        assertEquals(Triple(1L, 1L, 1L), revokt.counters().waits())
        release.countDown()
        closer.join(10_000)
        assertFalse(closer.isAlive, "close() returns once the loader stops")
        starter.join()
    }

    private fun onLoader() = Thread.currentThread().name.startsWith("revokt-loader")

    /**
     * With the start task in [hold] (started under `OBSERVE`, so the seed loads on the loader), `ENFORCE`, a step-0
     * waiter, and `close()`, which interrupts the hold. While the loader still holds pending, a waiter woken then gets
     * [WAKE_GRACE_MILLIS] to evaluate; then the loader goes on, clears pending and exits, and the waiter is `NO_DATA`.
     */
    private fun closeOverHeldLoader(
        revokt: Revokt,
        hold: InterruptHold,
    ) {
        assertTrue(hold.entered.await(10, TimeUnit.SECONDS), "the start task holds the loader")
        revokt.enforcement = Enforcement.ENFORCE
        val handshake = Handshake { revokt.socketCheck() }
        revokt.awaitBlocked(handshake.thread)
        val closer = thread(name = "readiness-close") { revokt.close() }
        assertTrue(hold.interrupted.await(10, TimeUnit.SECONDS), "close() is stopping the loader")
        handshake.thread.join(WAKE_GRACE_MILLIS)
        hold.release.countDown()
        assertTrue(handshake.ended())
        closer.join(10_000)
        assertFalse(closer.isAlive)
        assertNoData(revokt, handshake)
    }

    /** [handshake], a step-0 waiter under `ENFORCE` that close() woke: rejected `NO_DATA`, never a pending allow. */
    private fun assertNoData(
        revokt: Revokt,
        handshake: Handshake,
    ) {
        val e = handshake.failure.get()
        assertTrue(e is RevoktCertificateException && e.verdict?.rejectingRule == Rule.NO_DATA, "$e")
        val counters = revokt.counters()
        assertEquals(1, counters.rejects.getValue(Rule.NO_DATA))
        assertEquals(Triple(1L, 0L, 0L), counters.waits(), "one wait, no timeout, no pending allow")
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

    private companion object {
        /** How long a waiter woken while pending would take to evaluate, at most; only the reorder mutant needs it. */
        const val WAKE_GRACE_MILLIS = 300L
    }
}

/** The first ready publication fixes public readiness (spec §4, data-path fixture (h)). */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ReadinessPublicationTest {
    @Test
    @Suppress("InjectDispatcher") // The state collector pauses the loader inline after the state flow CAS.
    fun `data-path (h) readyFuture succeeds when close follows a ready publication`() {
        val starterPublishing = CountDownLatch(1)
        val revokt =
            bare()
                .enforcement(Enforcement.OBSERVE)
                .policy(noneRequired)
                .revocationEngine(StubEngine())
                .also { it.loaderProbe = { starterPublishing.await(30, TimeUnit.SECONDS) } }
                .build()
        val pending = revokt.readyFuture()
        val readyCollector = InterruptHold()
        val releaseStarter = CountDownLatch(1)
        // Start the loader's task after the STARTED flip, while start()'s own publication is held.
        revokt.publicationProbe = {
            if (!revokt.onLoader() && !revokt.isClosed) {
                starterPublishing.countDown()
                releaseStarter.await(30, TimeUnit.SECONDS)
            }
        }
        val collector =
            CoroutineScope(Dispatchers.Unconfined).launch {
                revokt.state.collect { state ->
                    if (state.ready) {
                        try {
                            readyCollector.hold()
                        } catch (
                            @Suppress("SwallowedException") e: InterruptedException,
                        ) {
                            Thread.currentThread().interrupt()
                        }
                    }
                }
            }
        try {
            val starter = CompletableFuture.runAsync { revokt.start() }
            assertTrue(readyCollector.entered.await(10, TimeUnit.SECONDS), "the collector observed ready")
            assertFalse(revokt.isClosed)
            assertTrue(revokt.state.value.ready)
            assertFalse(pending.isDone, "the collector still holds the loader before readiness completion")

            val closer = CompletableFuture.runAsync { revokt.close() }
            assertTrue(
                readyCollector.interrupted.await(10, TimeUnit.SECONDS),
                "close flipped and is stopping the loader",
            )
            assertTrue(revokt.isClosed)
            readyCollector.release.countDown()

            // Spec §4: the first ready state determines readiness even if close() has since flipped the lifecycle.
            assertNull(pending.get(10, TimeUnit.SECONDS))
            closer.get(10, TimeUnit.SECONDS)
            assertNull(revokt.readyFuture().get(10, TimeUnit.SECONDS))
            releaseStarter.countDown()
            starter.get(10, TimeUnit.SECONDS)
        } finally {
            revokt.publicationProbe = null
            collector.cancel()
            starterPublishing.countDown()
            readyCollector.release.countDown()
            releaseStarter.countDown()
            revokt.close()
        }
    }

    /**
     * A started instance whose required dataset has no data, so `ready` is false, then made ready by the policy setter
     * on its own thread, which an inline collector holds at that publication: [block] runs while it is held, before the
     * setter could complete readiness.
     */
    @Suppress("InjectDispatcher") // The state collector pauses the setter's thread inline after the state flow CAS.
    private fun heldReadySetter(block: (Revokt, CompletableFuture<*>) -> Unit) {
        val revokt =
            bare()
                .enforcement(Enforcement.OBSERVE)
                .revocationEngine(StubEngine())
                .build()
        val observed = CountDownLatch(1)
        val release = CountDownLatch(1)
        revokt.start()
        val pending = revokt.readyFuture()
        assertFalse(revokt.state.value.ready, "the required dataset has no generation")
        val collector =
            CoroutineScope(Dispatchers.Unconfined).launch {
                revokt.state.collect { state ->
                    if (state.ready) {
                        observed.countDown()
                        release.await(30, TimeUnit.SECONDS)
                    }
                }
            }
        val setter = thread(name = "ready-setter") { revokt.policy = noneRequired }
        try {
            assertTrue(observed.await(10, TimeUnit.SECONDS), "the collector observed ready")
            assertFalse(pending.isDone, "the collector still holds the setter before readiness completion")
            block(revokt, pending)
            assertTrue(setter.isAlive, "still held")
        } finally {
            release.countDown()
            setter.join(10_000)
            collector.cancel()
            revokt.close()
        }
        assertNull(revokt.readyFuture().get(10, TimeUnit.SECONDS))
    }

    @Test
    fun `readyFuture succeeds when close ends while a policy setter's ready publication is held`() {
        heldReadySetter { revokt, pending ->
            CompletableFuture.runAsync { revokt.close() }.get(10, TimeUnit.SECONDS)
            assertNull(pending.get(10, TimeUnit.SECONDS), "the application had observed ready before close()")
            assertNull(revokt.readyFuture().get(10, TimeUnit.SECONDS))
        }
    }

    @Test
    fun `a ready state a later publish replaced still fixes readiness before close`() {
        heldReadySetter { revokt, pending ->
            CompletableFuture
                .runAsync {
                    revokt.policy = RevoktPolicy.DEFAULT
                    assertFalse(revokt.state.value.ready)
                    revokt.close()
                }.get(10, TimeUnit.SECONDS)
            assertNull(pending.get(10, TimeUnit.SECONDS))
        }
    }
}

/** No required dataset: `needsData` is false and `ready` is true once started. */
private val noneRequired: RevoktPolicy =
    RevoktPolicy.DEFAULT
        .newBuilder()
        .requiredDatasets(emptySet())
        .build()

/**
 * Holds the loader until close() interrupts it. Signals [interrupted], then waits for [release] before rethrowing.
 */
private class InterruptHold {
    val entered = CountDownLatch(1)
    val interrupted = CountDownLatch(1)
    val release = CountDownLatch(1)

    fun hold() {
        entered.countDown()
        try {
            CountDownLatch(1).await(30, TimeUnit.SECONDS)
        } catch (e: InterruptedException) {
            interrupted.countDown()
            release.await(30, TimeUnit.SECONDS)
            throw e
        }
    }
}

/** The platform trust under test: the recording delegate, whose anchors are the test CA. */
internal class ReadinessTrust : PlatformTrust {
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
