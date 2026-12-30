// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.runtime

import dev.revokt.ChainSource
import dev.revokt.CrliteQueryResult
import dev.revokt.Enforcement
import dev.revokt.EvaluatorRig
import dev.revokt.FakeX509Certificate
import dev.revokt.Finding
import dev.revokt.PathStatus
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktState
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.fixture
import dev.revokt.testing.Honest
import org.junit.jupiter.api.Timeout
import java.security.MessageDigest
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The listener ring, its side queue and the drain (spec §5.1 "Listeners", flow step 3b): the ring rows of the
 * `RevoktListenerTest` row in `test-plan.md`, over [Listeners] with built events, each listener's executor [Held]
 * unless stated, and the `OBSERVE` row over [Handshakes] with a revoked chain. The wiring through `Revokt` and its
 * trust manager is `RevoktListenerTest` in revokt-jsse.
 */
@Timeout(60)
class RevoktListenerTest {
    private val counters = LiveCounters()
    private val listeners = Listeners(counters)

    /** An executor that queues each task until [run] runs them, so a test holds a listener's drain. */
    private class Held : Executor {
        private val tasks = ArrayDeque<Runnable>()

        override fun execute(command: Runnable) {
            synchronized(tasks) { tasks.addLast(command) }
        }

        val queued: Int get() = synchronized(tasks) { tasks.size }

        fun run() {
            while (true) {
                val task = synchronized(tasks) { tasks.removeFirstOrNull() } ?: return
                task.run()
            }
        }
    }

    /** A listener recording each event's sequence. */
    private class Recording : RevoktListener {
        val sequences = ArrayList<Long>()
        val events = ArrayList<RevoktEvent>()

        override fun onVerdict(event: RevoktEvent) {
            sequences += event.sequence
            events += event
        }
    }

    private val path: Finding.Path =
        Finding.Path
            .Builder()
            .status(PathStatus.FOUND)
            .source(ChainSource.RECONSTRUCTED)
            .build()

    private val accepted: Verdict =
        Verdict.Accepted
            .Builder()
            .findings(listOf(path))
            .path(path)
            .build()

    private val rejected: Verdict =
        Verdict.Rejected
            .Builder()
            .rejectingRule(Rule.REVOKED)
            .firedRules(setOf(Rule.REVOKED))
            .findings(listOf(path))
            .path(path)
            .build()

    /** An `Accepted` verdict carrying `Finding.Exempted`: `Rejected` priority. */
    private val exempted: Verdict =
        Verdict.Accepted
            .Builder()
            .firedRules(setOf(Rule.NO_ISSUER))
            .findings(
                listOf(
                    path,
                    Finding.Exempted
                        .Builder()
                        .rule(Rule.NO_ISSUER)
                        .build(),
                ),
            ).path(path)
            .build()

    private fun emit(
        verdict: Verdict,
        times: Int = 1,
    ) = repeat(times) {
        listeners.emit { sequence ->
            RevoktEvent
                .Builder()
                .sequence(sequence)
                .atMillis(0)
                .chainSha256(ByteArray(32))
                .verdict(verdict)
                .enforcement(Enforcement.OBSERVE)
                .build()
        }
    }

    private fun register(executor: Executor = Held()): Recording = Recording().also { listeners.add(it, executor) }

    @Test
    fun `65 Accepted events with the executor held drop the oldest`() {
        val held = Held()
        val listener = register(held)
        emit(accepted, 65)
        held.run()
        assertEquals((2L..65L).toList(), listener.sequences)
        assertEquals(1, counters.snapshot(0).droppedEvents)
        assertEquals(0, counters.snapshot(0).droppedRejectedEvents)
    }

    @Test
    fun `66 Accepted events reach the listener as the last 64, after a sequence jump`() {
        val held = Held()
        val listener = register(held)
        emit(accepted, 66)
        held.run()
        assertEquals((3L..66L).toList(), listener.sequences)
        assertEquals(2, counters.snapshot(0).droppedEvents)
    }

    @Test
    fun `a Rejected event into a full ring evicts the oldest Accepted one`() {
        val held = Held()
        val listener = register(held)
        emit(rejected)
        emit(accepted, 63)
        emit(rejected)
        assertEquals(64 to 0, listeners.held())
        held.run()
        assertEquals(
            listOf(1L) + (3L..65L).toList(),
            listener.sequences,
            "the oldest Accepted one, sequence 2, is gone",
        )
        assertEquals(1, counters.snapshot(0).droppedEvents)
    }

    @Test
    fun `65 Rejected events move the oldest to the side queue, and the listener receives all 65 in order`() {
        val held = Held()
        val listener = register(held)
        emit(rejected, 65)
        assertEquals(64 to 1, listeners.held())
        held.run()
        assertEquals((1L..65L).toList(), listener.sequences)
        assertEquals(0, counters.snapshot(0).droppedEvents)
        assertEquals(0, counters.snapshot(0).droppedRejectedEvents)
    }

    @Test
    fun `an Exempted event has Rejected priority and overflows to the side queue`() {
        val held = Held()
        val listener = register(held)
        emit(exempted, 65)
        assertEquals(64 to 1, listeners.held())
        held.run()
        assertEquals((1L..65L).toList(), listener.sequences)
        assertEquals(0, counters.snapshot(0).droppedEvents)
    }

    @Test
    fun `an Accepted event into a ring of 64 Rejected ones is itself dropped, and nothing moves to the side queue`() {
        val held = Held()
        val listener = register(held)
        emit(rejected, 64)
        emit(accepted)
        assertEquals(64 to 0, listeners.held())
        held.run()
        assertEquals((1L..64L).toList(), listener.sequences)
        assertEquals(1, counters.snapshot(0).droppedEvents)
    }

    @Test
    fun `64 + 4,097 Rejected events drop the side queue's oldest once`() {
        val held = Held()
        val listener = register(held)
        emit(rejected, 64 + 4_097)
        assertEquals(64 to 4_096, listeners.held())
        held.run()
        assertEquals((2L..4_161L).toList(), listener.sequences)
        assertEquals(1, counters.snapshot(0).droppedRejectedEvents)
        assertEquals(0, counters.snapshot(0).droppedEvents)
    }

    @Test
    fun `with no listener registered nothing is enqueued and no drop is counted`() {
        var built = 0
        repeat(70) { listeners.emit { error("built ${++built}") } }
        assertEquals(0, built)
        assertEquals(0 to 0, listeners.held())
        // Registered, then removed: the ring is released whole, and later events are not enqueued either.
        val held = Held()
        val listener = register(held)
        emit(rejected, 3)
        listeners.remove(listener)
        assertEquals(0 to 0, listeners.held())
        emit(rejected, 70)
        assertEquals(0 to 0, listeners.held())
        held.run()
        assertTrue(listener.sequences.isEmpty())
        assertEquals(0, counters.snapshot(0).droppedEvents)
        assertEquals(0, counters.snapshot(0).droppedRejectedEvents)
    }

    @Test
    fun `with the listener drained, 64 Rejected events then one Accepted deliver the Accepted one`() {
        val held = Held()
        val listener = register(held)
        emit(rejected, 64)
        held.run()
        assertEquals(0 to 0, listeners.held(), "every cursor passed them: released")
        emit(accepted)
        held.run()
        assertEquals((1L..65L).toList(), listener.sequences)
        assertEquals(0, counters.snapshot(0).droppedEvents)
    }

    @Test
    fun `the side queue is empty once the slowest of two listeners has drained`() {
        val fast = Held()
        val slow = Held()
        val first = register(fast)
        val second = register(slow)
        emit(rejected, 65)
        fast.run()
        assertEquals(64 to 1, listeners.held(), "the slow listener has not read them")
        slow.run()
        assertEquals(0 to 0, listeners.held())
        assertEquals((1L..65L).toList(), first.sequences)
        assertEquals((1L..65L).toList(), second.sequences)
    }

    @Test
    fun `a removeListener during a drain delivers nothing after the current event`() {
        val held = Held()
        val seen = ArrayList<Long>()
        val listener =
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    seen += event.sequence
                    if (event.sequence == 2L) listeners.remove(this)
                }
            }
        listeners.add(listener, held)
        emit(accepted, 5)
        held.run()
        assertEquals(listOf(1L, 2L), seen)
        emit(accepted)
        held.run()
        assertEquals(listOf(1L, 2L), seen)
    }

    @Test
    fun `a listener registered later sees only later events, and the ring keeps what an earlier one has not read`() {
        val early = Held()
        val first = register(early)
        emit(accepted, 3)
        val late = Held()
        val second = register(late)
        emit(accepted, 2)
        late.run()
        assertEquals(listOf(4L, 5L), second.sequences)
        assertEquals(5 to 0, listeners.held())
        early.run()
        assertEquals((1L..5L).toList(), first.sequences)
        assertEquals(0 to 0, listeners.held())
    }

    @Test
    fun `one drain task per listener while one is scheduled`() {
        val held = Held()
        register(held)
        emit(accepted, 10)
        assertEquals(1, held.queued)
    }

    @Test
    fun `a throwing onVerdict counts listenerFailures, and the drain continues`() {
        val held = Held()
        val seen = ArrayList<Long>()
        listeners.add(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    seen += event.sequence
                    if (event.sequence % 2 == 0L) error("listener")
                }
            },
            held,
        )
        emit(accepted, 4)
        held.run()
        assertEquals((1L..4L).toList(), seen)
        assertEquals(2, counters.snapshot(0).listenerFailures)
        assertEquals(0 to 0, listeners.held(), "the cursor did not stall")
    }

    @Test
    fun `an executor that throws counts listenerFailures and removes its listener`() {
        val listener = Recording()
        var calls = 0
        listeners.add(listener) {
            calls++
            throw java.util.concurrent.RejectedExecutionException("shut down")
        }
        emit(rejected, 3)
        assertEquals(1, calls, "removed after the first refusal")
        assertEquals(1, counters.snapshot(0).listenerFailures)
        assertFalse(listeners.active)
        assertEquals(0 to 0, listeners.held())
    }

    /** A listener whose `onVerdict(1)` blocks until [release]; [received] counts down per event, [stated] per state. */
    private class Blocking(
        events: Int,
    ) : RevoktListener {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val received = CountDownLatch(events)
        val stated = CountDownLatch(1)
        val sequences: MutableList<Long> = Collections.synchronizedList(ArrayList())
        val states: MutableList<RevoktState> = Collections.synchronizedList(ArrayList())

        override fun onVerdict(event: RevoktEvent) {
            if (event.sequence == 1L) {
                entered.countDown()
                assertTrue(release.await(30, TimeUnit.SECONDS))
            }
            sequences += event.sequence
            received.countDown()
        }

        override fun onStateChanged(state: RevoktState) {
            states += state
            stated.countDown()
        }
    }

    private fun pool(): ExecutorService = Executors.newSingleThreadExecutor().also { pools += it }

    private val pools = ArrayList<ExecutorService>()

    @AfterTest
    fun shutDown() {
        pools.forEach { it.shutdownNow() }
    }

    private fun CountDownLatch.awaitOrFail() = assertTrue(await(30, TimeUnit.SECONDS), "timed out")

    @Test
    fun `a slice the drain has copied takes no ring room, so an event after it drops nothing`() {
        val listener = Blocking(65)
        // Held until all 64 are in, then the drain runs on its own thread, which goes on to the next tasks.
        val held = Held()
        listeners.add(listener) { held.execute(it) }
        emit(accepted, 64)
        val drainer = pool()
        drainer.execute { held.run() }
        listener.entered.awaitOrFail() // the drain copied 1..64 and is in onVerdict(1)
        assertEquals(0 to 0, listeners.held())
        emit(accepted)
        listener.release.countDown()
        // The drain's re-check picks up event 65 in the same task, or the queued task does.
        drainer.execute { held.run() }
        listener.received.awaitOrFail()
        assertEquals((1L..65L).toList(), listener.sequences)
        assertEquals(0, counters.snapshot(0).droppedEvents)
    }

    @Test
    fun `a state published while the drain holds its flag is delivered without a further event`() {
        val listener = Blocking(1)
        val executes = AtomicInteger()
        val executor = pool()
        listeners.add(listener) {
            executes.incrementAndGet()
            executor.execute(it)
        }
        emit(accepted)
        listener.entered.awaitOrFail()
        val before = executes.get()
        val started = state(RevoktLifecycle.STARTED)
        listeners.publishState { started }
        assertEquals(before, executes.get(), "the flag was set: no second drain task")
        listener.release.countDown()
        listener.stated.awaitOrFail()
        assertEquals(listOf(started), listener.states)
    }

    @Test
    fun `a listener's InterruptedException is counted and the interrupt restored`() {
        val held = Held()
        listeners.add(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent): Unit = throw InterruptedException("listener")
            },
            held,
        )
        emit(accepted)
        try {
            held.run()
            assertTrue(Thread.currentThread().isInterrupted, "the interrupt is kept")
        } finally {
            Thread.interrupted()
        }
        assertEquals(1, counters.snapshot(0).listenerFailures)
    }

    @Test
    fun `after a fatal error in onVerdict the next drain is scheduled and delivers the rest, from that event`() {
        val held = Held()
        val seen = ArrayList<Long>()
        var thrown = false
        listeners.add(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    seen += event.sequence
                    if (event.sequence == 2L && !thrown) {
                        thrown = true
                        throw OutOfMemoryError("listener")
                    }
                }
            },
            held,
        )
        emit(accepted, 3)
        assertFailsWith<OutOfMemoryError> { held.run() }
        assertEquals(listOf(1L, 2L), seen)
        emit(accepted)
        assertEquals(1, held.queued, "the flag was cleared, so the next enqueue schedules a drain")
        held.run()
        assertEquals(listOf(1L, 2L, 2L, 3L, 4L), seen, "at least once after a fatal error")
        assertEquals(0, counters.snapshot(0).listenerFailures, "a fatal error is not counted")
    }

    @Test
    fun `a fatal error from execute propagates once its listener is removed`() {
        val listener = Recording()
        listeners.add(listener) { throw OutOfMemoryError("execute") }
        assertFailsWith<OutOfMemoryError> { emit(accepted) }
        assertFalse(listeners.active)
        assertEquals(0 to 0, listeners.held())
        emit(accepted, 70)
        assertEquals(0 to 0, listeners.held())
        assertTrue(listener.sequences.isEmpty())
    }

    @Test
    fun `step 3b runs under one catch, so a throw building the event never reaches the caller`() {
        val h = Honest()
        val fixture = h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
        val rig = EvaluatorRig(fixture, engine = StubEngine.always(CrliteQueryResult.REVOKED))
        val handshakes = rig.handshakes(counters, listeners) { error("consumer clock") }
        val held = Held()
        val listener = register(held)
        val chain = listOf(h.leaf.der, h.intermediate.der).map { der -> FakeX509Certificate({ der }) }.toTypedArray()
        for (enforcement in listOf(Enforcement.OBSERVE, Enforcement.ENFORCE)) {
            val verdict = handshakes.evaluate(chain, null, rig.indexed!!, enforcement)
            assertEquals(Rule.REVOKED, verdict.rejectingRule, "the verdict, as with no listener")
        }
        held.run()
        assertTrue(listener.sequences.isEmpty())
        assertEquals(2, counters.snapshot(0).listenerFailures)
        assertEquals(0 to 0, listeners.held())
    }

    private fun state(lifecycle: RevoktLifecycle): RevoktState =
        RevoktState
            .Builder()
            .lifecycle(lifecycle)
            .enforcement(Enforcement.OBSERVE)
            .build()

    @Test
    fun `states are delivered as the StateFlow is - the current one at registration, then conflated and distinct`() {
        val created = state(RevoktLifecycle.CREATED)
        listeners.publishState { created }
        val held = Held()
        val seen = ArrayList<RevoktState>()
        listeners.add(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) = Unit

                override fun onStateChanged(state: RevoktState) {
                    seen += state
                }
            },
            held,
        )
        held.run()
        assertEquals(listOf(created), seen, "the current state at registration")
        // An equal state again is not delivered again.
        listeners.publishState { state(RevoktLifecycle.CREATED) }
        held.run()
        assertEquals(listOf(created), seen)
        // Two states while held: only the latest.
        listeners.publishState { state(RevoktLifecycle.STARTED) }
        listeners.publishState { state(RevoktLifecycle.CLOSED) }
        held.run()
        assertEquals(listOf(RevoktLifecycle.CREATED, RevoktLifecycle.CLOSED), seen.map { it.lifecycle })
    }

    @Test
    fun `under OBSERVE a revoked chain is one event with enforced false and wouldRejects REVOKED 1`() {
        val h = Honest()
        val fixture = h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
        val rig = EvaluatorRig(fixture, engine = StubEngine.always(CrliteQueryResult.REVOKED))
        val handshakes = rig.handshakes(counters, listeners) { 1_234 }
        val chain = listOf(h.leaf.der, h.intermediate.der)
        val held = Held()
        val listener = register(held)
        val verdict =
            handshakes.evaluate(
                chain
                    .map { der ->
                        FakeX509Certificate({ der })
                    }.toTypedArray(),
                "Example.COM.",
                rig.indexed!!,
                Enforcement.OBSERVE,
            )
        held.run()
        val event = listener.events.single()
        assertEquals(verdict, event.verdict)
        assertEquals(Rule.REVOKED, event.verdict.rejectingRule)
        assertFalse(event.rejectedUnderEnforce)
        assertEquals(Enforcement.OBSERVE, event.enforcement)
        assertEquals("example.com", event.host, "host', once")
        assertEquals(1_234, event.atMillis)
        assertEquals(0, event.policyEpoch)
        assertNull(event.shadowVerdict)
        assertContentEquals(chainHash(chain), event.chainSha256)
        assertContentEquals(
            (CertificateParser.parse(h.leaf.der) as CertificateParse.Parsed).certificate.rawSerial(),
            event.leafSerial,
        )
        val snapshot = counters.snapshot(0)
        assertEquals(1, snapshot.wouldRejects.getValue(Rule.REVOKED))
        assertEquals(0, snapshot.rejects.getValue(Rule.REVOKED))

        // Under ENFORCE the same chain is enforced; the caller throws at step 4.
        handshakes.evaluate(
            chain
                .map { der ->
                    FakeX509Certificate({ der })
                }.toTypedArray(),
            null,
            rig.indexed!!,
            Enforcement.ENFORCE,
        )
        held.run()
        assertTrue(listener.events.last().rejectedUnderEnforce)
        assertNull(listener.events.last().host)
        assertEquals(1, counters.snapshot(0).rejects.getValue(Rule.REVOKED))
    }

    @Test
    fun `an unobserved handshake counts and builds no event, and an event's arrays are copies`() {
        val h = Honest()
        val fixture = h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
        val rig = EvaluatorRig(fixture, engine = StubEngine.always(CrliteQueryResult.REVOKED))
        val handshakes = rig.handshakes(counters, listeners)
        val chain = arrayOf(h.leaf.der, h.intermediate.der).map { der -> FakeX509Certificate({ der }) }.toTypedArray()
        handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.OBSERVE)
        assertEquals(1, counters.snapshot(0).evaluations)
        assertEquals(0 to 0, listeners.held())

        val held = Held()
        val listener = register(held)
        handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.OBSERVE)
        held.run()
        val event = listener.events.single()
        event.chainSha256[0] = (event.chainSha256[0] + 1).toByte()
        event.leafSerial!![0] = 0x7f
        assertEquals(event, listener.events.single())
        assertContentEquals(chainHash(listOf(h.leaf.der, h.intermediate.der)), event.chainSha256)
    }

    /** spec §5.1 flow step 2: SHA-256 over `u32be(length) ‖ DER` of each certificate in order. */
    private fun chainHash(chain: List<ByteArray>): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        for (der in chain) {
            digest.update(
                java.nio.ByteBuffer
                    .allocate(4)
                    .putInt(der.size)
                    .array(),
            )
            digest.update(der)
        }
        return digest.digest()
    }
}
