// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.X509TrustManager
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotSame
import kotlin.test.assertTrue

/**
 * `addListener` and `removeListener` (spec §4 `RevoktListener`, `RevoktEvent`, §5.1 "Listeners" and flow step 3b)
 * through `Revokt` and its trust manager's direct calls: the wiring rows of the `RevoktListenerTest` row of
 * `test-plan.md` and the two listener rows of fixture (h). The ring, side-queue and drain rules over built events, and
 * the `OBSERVE` row over a revoked chain, are `RevoktListenerTest` in revokt-engine, since no revokt-jsse test
 * installs a generation. A rejecting configuration here is the refusing verifier with no PKIX fallback under `STRICT`:
 * the honest chain the platform accepts is `NO_ISSUER(PLATFORM_ONLY)`, which `STRICT` rejects.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktListenerTest {
    private val opened = ArrayList<Revokt>()
    private val executors = ArrayList<ExecutorService>()

    @AfterTest
    fun closeAll() {
        opened.forEach { it.close() }
        executors.forEach { it.shutdownNow() }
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

    /** A verifier that verifies no signature, so the walker finds no path: `NO_ISSUER(PLATFORM_ONLY)`. */
    private val refusingVerifier =
        object : SignatureVerifier {
            override fun verify(
                sigAlg: ByteArray,
                spki: ByteArray,
                message: ByteArray,
                signature: ByteArray,
            ): VerifyResult = VerifyResult.INVALID

            override fun unsupportedOids(): Set<String> = emptySet()
        }

    /** `STRICT` without data: it rejects `NO_ISSUER` and `PARSE_FAILED`. */
    private val rejecting: RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    private val chain: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate, TestPki.ca)

    private fun refusing(
        enforcement: Enforcement = Enforcement.OBSERVE,
        policy: RevoktPolicy = rejecting,
    ): Revokt =
        bare()
            .enforcement(enforcement)
            .policy(policy)
            .signatureVerifier(refusingVerifier)
            .pkixFallback(false)
            .also {
                it.platformTrust = TestTrust()
                it.revocationEngine(StubEngine())
            }.build()
            .also { opened += it }

    private var hosts = 0

    /**
     * One handshake of [chain], each at a host of its own, so each is a verdict-cache miss and emits its event (a hit
     * emits none, spec §5.1 flow step 3b).
     */
    private fun Revokt.check() {
        trustManager.checkServerTrusted(chain, "UNKNOWN", "h${hosts++}.test")
    }

    private fun thread(): ExecutorService = Executors.newSingleThreadExecutor().also { executors += it }

    /** An executor that queues each task until [run] runs them. */
    private class Held : Executor {
        private val tasks = ArrayDeque<Runnable>()

        override fun execute(command: Runnable) {
            synchronized(tasks) { tasks.addLast(command) }
        }

        fun run() {
            while (true) {
                val task = synchronized(tasks) { tasks.removeFirstOrNull() } ?: return
                task.run()
            }
        }
    }

    /** Records each event and state, counting down [events] per event. */
    private open class Recording(
        count: Int = 0,
    ) : RevoktListener {
        val events: MutableList<RevoktEvent> = Collections.synchronizedList(ArrayList())
        val states: MutableList<RevoktState> = Collections.synchronizedList(ArrayList())
        val threads: MutableList<Thread> = Collections.synchronizedList(ArrayList())
        val received = CountDownLatch(count)

        override fun onVerdict(event: RevoktEvent) {
            threads += Thread.currentThread()
            events += event
            received.countDown()
        }

        override fun onStateChanged(state: RevoktState) {
            states += state
        }
    }

    private fun CountDownLatch.awaitOrFail() = assertTrue(await(30, TimeUnit.SECONDS), "timed out")

    @Test
    fun `data-path (h) two listeners registered before the first handshake each receive every event in order`() {
        val revokt = refusing()
        val first = Recording(5)
        val second = Recording(5)
        revokt.addListener(first, thread())
        revokt.addListener(second, thread())
        revokt.start()
        repeat(5) { revokt.check() }
        first.received.awaitOrFail()
        second.received.awaitOrFail()
        assertEquals((1L..5L).toList(), first.events.map { it.sequence })
        assertEquals((1L..5L).toList(), second.events.map { it.sequence })
        assertEquals(first.events, second.events, "one event per verdict, the same to both")
    }

    @Test
    fun `data-path (h) an enqueue racing a drain's flag clear is still delivered without a further handshake`() {
        val revokt = refusing()
        revokt.start()
        val inFirst = CountDownLatch(1)
        val proceed = CountDownLatch(1)
        val listener =
            object : Recording(2) {
                override fun onVerdict(event: RevoktEvent) {
                    if (event.sequence == 1L) {
                        inFirst.countDown()
                        proceed.await(30, TimeUnit.SECONDS)
                    }
                    super.onVerdict(event)
                }
            }
        val executes = AtomicInteger()
        val pool = thread()
        revokt.addListener(listener) {
            executes.incrementAndGet()
            pool.execute(it)
        }
        revokt.check()
        inFirst.awaitOrFail()
        // The drain is delivering event 1 with its flag set: this enqueue submits nothing of its own.
        val before = executes.get()
        revokt.check()
        assertEquals(before, executes.get(), "the flag was set, so no second drain task")
        proceed.countDown()
        listener.received.awaitOrFail()
        assertEquals(listOf(1L, 2L), listener.events.map { it.sequence })
    }

    @Test
    fun `a listener registered later sees only later events`() {
        val revokt = refusing()
        revokt.start()
        val early = Recording(3)
        revokt.addListener(early, thread())
        revokt.check()
        val late = Recording(2)
        revokt.addListener(late, thread())
        revokt.check()
        revokt.check()
        early.received.awaitOrFail()
        late.received.awaitOrFail()
        assertEquals(listOf(1L, 2L, 3L), early.events.map { it.sequence })
        assertEquals(listOf(2L, 3L), late.events.map { it.sequence })
    }

    @Test
    fun `a throwing onVerdict counts listenerFailures and the drain continues`() {
        val revokt = refusing()
        revokt.start()
        val listener =
            object : Recording(3) {
                override fun onVerdict(event: RevoktEvent) {
                    super.onVerdict(event)
                    if (event.sequence != 3L) error("listener ${event.sequence}")
                }
            }
        revokt.addListener(listener, thread())
        repeat(3) { revokt.check() }
        listener.received.awaitOrFail()
        assertEquals(listOf(1L, 2L, 3L), listener.events.map { it.sequence })
        assertEquals(2, revokt.status().listenerFailures)
    }

    @Test
    fun `an executor that is shut down removes its listener`() {
        val revokt = refusing()
        revokt.start()
        val listener = Recording(1)
        val executor = thread()
        revokt.addListener(listener, executor)
        revokt.check()
        listener.received.awaitOrFail()
        executor.shutdown()
        assertTrue(executor.awaitTermination(30, TimeUnit.SECONDS))
        revokt.check()
        assertEquals(1, revokt.status().listenerFailures, "the refused submission")
        revokt.check()
        assertEquals(1, revokt.status().listenerFailures, "removed: nothing submitted again")
        assertEquals(listOf(1L), listener.events.map { it.sequence })
    }

    @Test
    fun `onStateChanged sees STARTED, then CLOSED`() {
        val revokt = refusing()
        revokt.start()
        val started = CountDownLatch(1)
        val closed = CountDownLatch(1)
        val listener =
            object : Recording() {
                override fun onStateChanged(state: RevoktState) {
                    super.onStateChanged(state)
                    if (state.lifecycle == RevoktLifecycle.STARTED) started.countDown()
                    if (state.lifecycle == RevoktLifecycle.CLOSED) closed.countDown()
                }
            }
        revokt.addListener(listener, thread())
        // The registration's delivery first: a close() before it would conflate it away, as the StateFlow does.
        started.awaitOrFail()
        revokt.close()
        closed.awaitOrFail()
        val states = listener.states.toList()
        assertEquals(RevoktLifecycle.STARTED, states.first().lifecycle, "the current state at registration")
        assertEquals(RevoktLifecycle.CLOSED, states.last().lifecycle)
        assertEquals(revokt.state.value, states.last())
        assertTrue(states.zipWithNext().none { (a, b) -> a == b }, "distinct: $states")
    }

    @Test
    fun `a listener whose executor is held while two states publish gets only the latest, never one state twice`() {
        val revokt = refusing()
        val held = Held()
        val listener = Recording()
        revokt.addListener(listener, held)
        revokt.start()
        revokt.close()
        held.run()
        assertEquals(listOf(revokt.state.value), listener.states, "CREATED and STARTED conflated away")
        assertEquals(RevoktLifecycle.CLOSED, listener.states.single().lifecycle)
        revokt.close()
        held.run()
        assertEquals(1, listener.states.size)
    }

    @Test
    fun `onVerdict runs on the listener's executor, never on the handshake thread`() {
        val revokt = refusing(Enforcement.ENFORCE)
        revokt.start()
        val listener = Recording(2)
        val executor = thread()
        val executorThread = executor.submit<Thread> { Thread.currentThread() }.get(30, TimeUnit.SECONDS)
        revokt.addListener(listener, executor)
        repeat(2) { assertFailsWith<RevoktCertificateException> { revokt.check() } }
        listener.received.awaitOrFail()
        assertTrue(listener.threads.all { it === executorThread })
        assertTrue(listener.threads.none { it === Thread.currentThread() })
    }

    @Test
    fun `an event carries host', the chain hash, the leaf serial, the verdict and the enforcement read once`() {
        val enforced = refusing(Enforcement.ENFORCE)
        enforced.start()
        val listener = Recording(1)
        enforced.addListener(listener, thread())
        val thrown =
            assertFailsWith<RevoktCertificateException> {
                enforced.trustManager.checkServerTrusted(chain, "UNKNOWN", "Example.COM.")
            }
        listener.received.awaitOrFail()
        val event = listener.events.single()
        assertEquals<Verdict?>(thrown.verdict, event.verdict)
        assertEquals(Rule.NO_ISSUER, event.verdict.rule)
        assertTrue(event.enforced)
        assertEquals(Enforcement.ENFORCE, event.enforcement)
        assertEquals("example.com", event.host)
        assertContentEquals(chainHash(chain), event.chainSha256)
        assertContentEquals(
            TestPki.loopback.certificate.serialNumber
                .toByteArray(),
            event.leafSerial,
        )
        assertEquals(null, event.shadowVerdict)
        assertNotSame(event.chainSha256, event.chainSha256, "a copy each read")

        val observed = refusing(Enforcement.OBSERVE)
        observed.start()
        val watcher = Recording(1)
        observed.addListener(watcher, thread())
        observed.trustManager.checkServerTrusted(chain, "UNKNOWN")
        watcher.received.awaitOrFail()
        val o = watcher.events.single()
        assertIs<Verdict.Rejected>(o.verdict)
        assertFalse(o.enforced)
        assertEquals(Enforcement.OBSERVE, o.enforcement)
        assertEquals(null, o.host, "the 2-arg overload has no host")
        assertEquals(1, observed.status().wouldRejects.getValue(Rule.NO_ISSUER))
    }

    @Test
    fun `an exempted verdict is emitted, Accepted with its Exempted finding`() {
        val exempting =
            rejecting
                .newBuilder()
                .exempt(Rule.NO_ISSUER, Exemption.platformOnly())
                .build()
        val revokt = refusing(Enforcement.ENFORCE, exempting)
        revokt.start()
        val listener = Recording(1)
        revokt.addListener(listener, thread())
        revokt.check()
        listener.received.awaitOrFail()
        val event = listener.events.single()
        assertIs<Verdict.Accepted>(event.verdict)
        assertTrue(event.verdict.findings.any { it is Finding.Exempted })
        assertFalse(event.enforced)
    }

    @Test
    fun `Evaluator evaluate emits no event, and nothing is emitted outside STARTED or under OFF`() {
        val revokt = refusing()
        val held = Held()
        val listener = Recording()
        revokt.addListener(listener, held)
        revokt.check()
        revokt.start()
        revokt.evaluator.evaluate(
            EvaluationRequest
                .Builder()
                .presented(chain.map { it.encoded })
                .build(),
        )
        revokt.close()
        revokt.check()
        val off = refusing(Enforcement.OFF)
        off.addListener(listener, held)
        off.start()
        off.check()
        held.run()
        assertTrue(listener.events.isEmpty())
    }

    @Test
    fun `removeListener stops delivery to that listener only`() {
        val revokt = refusing()
        revokt.start()
        val held = Held()
        val gone = Recording()
        val kept = Recording()
        revokt.addListener(gone, held)
        revokt.addListener(kept, held)
        revokt.check()
        revokt.removeListener(gone)
        revokt.check()
        held.run()
        assertTrue(gone.events.isEmpty())
        assertEquals(listOf(1L, 2L), kept.events.map { it.sequence })
    }

    @Test
    fun `a second addListener of the same instance is a no-op, and one removeListener removes it`() {
        val revokt = refusing()
        revokt.start()
        val first = Held()
        val second = Held()
        val listener = Recording()
        revokt.addListener(listener, first)
        revokt.addListener(listener, second)
        revokt.check()
        first.run()
        second.run()
        assertEquals(listOf(1L), listener.events.map { it.sequence }, "delivered once, on the first executor")
        assertEquals(1, listener.states.size, "the current state once")
        revokt.removeListener(listener)
        revokt.check()
        first.run()
        second.run()
        assertEquals(listOf(1L), listener.events.map { it.sequence })
    }

    @Test
    fun `a clock that throws in step 3b leaves the handshake as it is with no listener, under OBSERVE and ENFORCE`() {
        for (enforcement in listOf(Enforcement.OBSERVE, Enforcement.ENFORCE)) {
            // The handshake's outcome: the verdict it threw, or null when it returned.
            fun outcome(listened: Boolean): Pair<Verdict?, Long> {
                val broken =
                    java.util.concurrent.atomic
                        .AtomicBoolean(false)
                val clock =
                    object : java.time.Clock() {
                        override fun getZone(): java.time.ZoneId = java.time.ZoneOffset.UTC

                        override fun withZone(zone: java.time.ZoneId?): java.time.Clock = this

                        override fun instant(): java.time.Instant {
                            check(!broken.get()) { "consumer clock" }
                            return java.time.Instant.now()
                        }
                    }
                val revokt =
                    bare()
                        .enforcement(enforcement)
                        .policy(rejecting)
                        .signatureVerifier(refusingVerifier)
                        .pkixFallback(false)
                        .clock(clock)
                        .also {
                            it.platformTrust = TestTrust()
                            it.revocationEngine(StubEngine())
                        }.build()
                        .also { opened += it }
                revokt.start()
                if (listened) revokt.addListener(Recording(), thread())
                broken.set(true)
                val thrown =
                    try {
                        revokt.check()
                        null
                    } catch (e: RevoktCertificateException) {
                        e.verdict
                    }
                return thrown to revokt.status().listenerFailures
            }
            val (alone, aloneFailures) = outcome(listened = false)
            val (listened, failures) = outcome(listened = true)
            assertEquals(alone, listened, "$enforcement: the same step-4 outcome with a listener")
            assertEquals(enforcement == Enforcement.ENFORCE, listened != null, "$enforcement")
            assertEquals(0, aloneFailures)
            assertEquals(1, failures, "$enforcement: the step-3b throw is counted")
        }
    }

    /** spec §5.1 flow step 2: SHA-256 over `u32be(length) ‖ DER` of each certificate in order. */
    private fun chainHash(certificates: Array<X509Certificate>): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        for (certificate in certificates) {
            val der = certificate.encoded
            digest.update(ByteBuffer.allocate(Int.SIZE_BYTES).putInt(der.size).array())
            digest.update(der)
        }
        return digest.digest()
    }
}
