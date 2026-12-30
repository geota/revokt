// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.FilterFormat
import dev.revokt.Outcome
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.UnevaluatedReason
import dev.revokt.VerifyResult
import dev.revokt.WarningCode
import dev.revokt.jsse.fetch.TestPki
import dev.revokt.verify.JcaSignatureVerifier
import kotlinx.coroutines.flow.first
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * `Revokt.start()`, `close()` and `evaluator` (spec §4, §5.1 "Lifecycle" and `close()`, §11's 0.2 row; §9 data-path
 * (g)'s sole-seed item and (h)'s 0.2 items). The data paths over a signed seed are `CrliteRuntimeTest`'s (revokt-engine),
 * where the seed fixtures live; here a seed is a header only, or bytes that are not a seed. The timeout runs on a
 * separate thread, so a `close()` that waits uninterruptibly fails its test instead of hanging the run.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
@Suppress("LargeClass") // The lifecycle's rows in one place: start, close, the STARTING racers and the drain.
class RevoktLifecycleTest {
    private val engine = StubEngine()
    private val released = CountDownLatch(1)
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun release() {
        released.countDown()
        opened.forEach { it.close() }
    }

    /** Built over [with] (an engine goes into one `Revokt` only, so a loop passes a fresh one), closed after the test. */
    private fun Revokt.Builder.open(with: StubEngine = engine): Revokt =
        revocationEngine(with).build().also {
            opened +=
                it
        }

    /** A seed-only builder under [enforcement] whose seed is [seed]. */
    private fun seedOnly(
        seed: SeedSource,
        enforcement: Enforcement = Enforcement.ENFORCE,
    ): Revokt.Builder = bare().seed(seed).enforcement(enforcement)

    private fun request(): EvaluationRequest = EvaluationRequest.Builder().presented(listOf(ByteArray(1))).build()

    private fun loaderThreads(revokt: Revokt): List<Thread> =
        Thread.getAllStackTraces().keys.filter { it.name == "revokt-loader-${revokt.config.sequence}" }

    @Test
    fun `fixture h a seed-only start over an empty trust store succeeds and evaluate throws until an index exists`() {
        val stores = listOf<() -> List<X509Certificate>>({ emptyList() }, { error("store") })
        for (store in stores) {
            val builder = seedOnly(ScriptedSeed({ headerSeed() }).source, Enforcement.OBSERVE)
            builder.platformTrust = FakePlatformTrust(store)
            val revokt = builder.open(StubEngine())
            revokt.start()
            val e = assertFailsWith<IllegalStateException> { revokt.evaluator.evaluate(request()) }
            assertTrue("no candidate index" in e.message.orEmpty(), e.message)
        }
    }

    @Test
    fun `with the default trust store start publishes an index and evaluate returns a verdict`() {
        val revokt = bare().enforcement(Enforcement.OBSERVE).open()
        revokt.start()
        val verdict = revokt.evaluator.evaluate(request())
        // One zero octet is not DER (§9.2 strict DER), so the leaf is NOT_DER.
        assertEquals(dev.revokt.PathStatus.NOT_DER, verdict.path.status, "$verdict")
    }

    @Test
    fun `fixture h evaluate throws in CREATED and after close`() {
        val revokt = bare().enforcement(Enforcement.OBSERVE).open()
        val created = assertFailsWith<IllegalStateException> { revokt.evaluator.evaluate(request()) }
        assertTrue("CREATED" in created.message.orEmpty(), created.message)
        revokt.start()
        revokt.close()
        val closed = assertFailsWith<IllegalStateException> { revokt.evaluator.evaluate(request()) }
        assertTrue("CLOSED" in closed.message.orEmpty(), closed.message)
    }

    @Test
    fun `fixture g a V4-only engine with the v3 seed and no fetching source throws SEED_UNREADABLE when sole`() {
        engine.advertised = setOf(FilterFormat.V4)
        val revokt = seedOnly(ScriptedSeed({ headerSeed(filterFormat = "V3") }).source).open()
        assertTrue(revokt.validate(Enforcement.ENFORCE).none { it.code == DiagnosticCode.FORMAT_UNSUPPORTED })
        repeat(2) {
            val e = assertFailsWith<IllegalStateException> { revokt.start() }
            assertTrue(e.message.orEmpty().startsWith("SEED_UNREADABLE"), e.message)
        }
        assertTrue(loaderThreads(revokt).isEmpty(), "a start() that throws starts no loader")
        val created = assertFailsWith<IllegalStateException> { revokt.evaluator.evaluate(request()) }
        assertTrue("CREATED" in created.message.orEmpty())
        assertEquals(0, engine.closes)
    }

    @Test
    fun `the sole-seed configuration throws SEED_UNREADABLE for bytes that are not a seed and for no archive`() {
        for (bytes in listOf<() -> ByteArray?>({ byteArrayOf(1, 2, 3) }, { null }, { headerSeed() })) {
            val revokt = seedOnly(ScriptedSeed(bytes).source).open(StubEngine())
            val e = assertFailsWith<IllegalStateException> { revokt.start() }
            assertTrue(e.message.orEmpty().startsWith("SEED_UNREADABLE"), e.message)
            assertFalse("1792587631204" in e.message.orEmpty(), "the message holds none of the seed's contents")
        }
    }

    @Test
    fun `outside the sole-seed configuration an unreadable or absent seed is logged and start succeeds`() {
        for (enforcement in listOf(Enforcement.OBSERVE, Enforcement.OFF)) {
            val seed = ScriptedSeed({ byteArrayOf(1, 2, 3) })
            val revokt = seedOnly(seed.source, enforcement).open(StubEngine())
            revokt.start()
            assertEquals(1, seed.opens, "the header read ended the load; the loader does not try again")
        }
        val allowing =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NO_DATA, Outcome.ALLOW)
                .build()
        val revokt = seedOnly(ScriptedSeed({ null }).source).policy(allowing).open()
        revokt.start()
    }

    @Test
    fun `under ENFORCE an unreadable seed for a dataset that is not required is logged and start succeeds`() {
        // NO_DATA rejects, but CRLITE is not required, so it can never be NO_DATA: not the sole-seed configuration
        // (spec §4 S bullet, V NO_DATA_AT_FLIP's condition), and the seed's failure is a warning, not a throw.
        val notRequired =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .build()
        assertEquals(Outcome.REJECT, notRequired.outcome(Rule.NO_DATA))
        for (bytes in listOf<() -> ByteArray?>({ byteArrayOf(1, 2, 3) }, { null })) {
            val revokt = seedOnly(ScriptedSeed(bytes).source).policy(notRequired).open(StubEngine())
            revokt.start()
            assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
            val warnings = revokt.state.value.warnings
            assertTrue(warnings.any { it.code == WarningCode.SEED_UNREADABLE })
        }
    }

    @Test
    fun `a seed for another channel throws SEED_CHANNEL_MISMATCH under every enforcement`() {
        for (enforcement in Enforcement.entries) {
            val revokt =
                seedOnly(
                    ScriptedSeed({ headerSeed(channel = "DEFAULT") }).source,
                    enforcement,
                ).open(StubEngine())
            val e = assertFailsWith<IllegalStateException> { revokt.start() }
            assertTrue(e.message.orEmpty().startsWith("SEED_CHANNEL_MISMATCH"), e.message)
            assertTrue(loaderThreads(revokt).isEmpty())
        }
    }

    @Test
    fun `a V4-only engine with remote settings under ENFORCE throws FORMAT_UNSUPPORTED from start`() {
        engine.advertised = setOf(FilterFormat.V4)
        val revokt = bare().remoteSettings(remoteSettings()).open()
        val e = assertFailsWith<IllegalStateException> { revokt.start() }
        assertTrue("FORMAT_UNSUPPORTED" in e.message.orEmpty(), e.message)
        assertTrue(loaderThreads(revokt).isEmpty())
    }

    @Test
    fun `start and close are idempotent, start after close throws, and the engine closes once`() {
        val revokt = bare().enforcement(Enforcement.OBSERVE).open()
        revokt.start()
        revokt.start()
        revokt.close()
        revokt.close()
        assertEquals(1, engine.closes)
        val e = assertFailsWith<IllegalStateException> { revokt.start() }
        assertTrue("closed" in e.message.orEmpty())
    }

    @Test
    fun `close in CREATED closes the engine, and start then throws`() {
        val revokt = bare().enforcement(Enforcement.OBSERVE).open()
        revokt.close()
        assertEquals(1, engine.closes)
        assertFailsWith<IllegalStateException> { revokt.start() }
        assertTrue(loaderThreads(revokt).isEmpty())
    }

    @Test
    fun `the start task runs on one daemon loader thread named by the build sequence`() {
        val seed = ScriptedSeed({ headerSeed() })
        val revokt = seedOnly(seed.source, Enforcement.OBSERVE).open()
        val caller = Thread.currentThread()
        revokt.start()
        val loader = assertNotNull(seed.openedOn)
        assertTrue(seed.opens >= 2, "the header on the caller, then the load on the loader")
        assertTrue(loader !== caller)
        assertEquals("revokt-loader-${revokt.config.sequence}", loader.name)
        assertTrue(loader.isDaemon)
        val next = bare().enforcement(Enforcement.OBSERVE).revocationEngine(StubEngine()).build()
        assertEquals(revokt.config.sequence + 1, next.config.sequence)
        next.close()
    }

    @Test
    fun `start and close from the logger during the anchor step throw, and nothing starts or closes`() {
        for (call in listOf<(Revokt) -> Unit>({ it.start() }, { it.close() })) {
            val thrown = ArrayList<Throwable?>()
            val stub = StubEngine()
            lateinit var revokt: Revokt
            val builder = bare().enforcement(Enforcement.OBSERVE)
            builder.platformTrust = FakePlatformTrust { emptyList() }
            builder.logger =
                dev.revokt.RevoktLogger { _, message, _ ->
                    if ("no anchor snapshot" in message) thrown += runCatching { call(revokt) }.exceptionOrNull()
                }
            revokt = builder.open(stub)
            revokt.start()
            val e = thrown.single()
            assertTrue(e is IllegalStateException && "re-entrant" in e.message.orEmpty(), "$e")
            assertEquals(0, stub.closes, "the call back closed nothing")
            revokt.close()
            assertEquals(1, stub.closes)
            val loaders = loaderThreads(revokt)
            loaders.forEach { it.join(5_000) }
            assertTrue(loaders.none { it.isAlive }, "no loader thread outlives close()")
        }
    }

    @Test
    fun `close on the loader thread throws, before doing anything`() {
        val thrown = AtomicReference<Throwable>()
        lateinit var revokt: Revokt
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (Thread.currentThread().name.startsWith("revokt-loader-")) {
                    thrown.set(runCatching { revokt.close() }.exceptionOrNull())
                }
            }
        revokt = seedOnly(seed.source, Enforcement.OBSERVE).open()
        revokt.start()
        val e = assertNotNull(thrown.get())
        assertTrue(e is IllegalStateException && "loader thread" in e.message.orEmpty(), "$e")
        assertEquals(0, engine.closes)
        revokt.close()
        assertEquals(1, engine.closes)
    }

    @Test
    fun `start and close from the start thread's seed step throw instead of re-entering`() {
        val thrown = ArrayList<Throwable?>()
        lateinit var revokt: Revokt
        val seed =
            ScriptedSeed({ headerSeed() }) {
                thrown += runCatching { revokt.start() }.exceptionOrNull()
                thrown += runCatching { revokt.close() }.exceptionOrNull()
            }
        revokt = seedOnly(seed.source).open()
        assertFailsWith<IllegalStateException> { revokt.start() }
        assertTrue(thrown.size >= 2, "the header read and the load each called back")
        for (e in thrown) {
            assertTrue(e is IllegalStateException && "re-entrant" in e.message.orEmpty(), "$e")
        }
        assertEquals(0, engine.closes, "the re-entrant close() closed nothing")
    }

    /** A seed-only instance under OBSERVE whose loader blocks in the seed's open until [released]. */
    private fun blocked(awaitMillis: Long): Pair<Revokt, CountDownLatch> {
        val entered = CountDownLatch(1)
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (Thread.currentThread().name.startsWith("revokt-loader-")) {
                    entered.countDown()
                    // Uninterruptibly, as an install in progress is: close()'s cancel does not cut it short.
                    var interrupted = false
                    while (true) {
                        try {
                            released.await()
                            break
                        } catch (e: InterruptedException) {
                            interrupted = true
                        }
                    }
                    if (interrupted) Thread.currentThread().interrupt()
                }
            }
        return seedOnly(seed.source, Enforcement.OBSERVE).initialDataWaitMillis(awaitMillis).open() to entered
    }

    @Test
    fun `start waits for the start task up to initialDataWait, then returns STARTED`() {
        val (revokt, entered) = blocked(300)
        val began = System.nanoTime()
        revokt.start()
        val waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began)
        assertTrue(entered.await(0, TimeUnit.SECONDS), "the task is still running")
        assertTrue(waited >= 250, "waited $waited ms")
    }

    @Test
    fun `initialDataWait 0 returns at once and a second start does not wait`() {
        val (revokt, _) = blocked(0)
        val began = System.nanoTime()
        revokt.start()
        revokt.start()
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began) < 1_000)
    }

    @Test
    fun `a start interrupted in its wait returns STARTED with the interrupt kept`() {
        val (revokt, entered) = blocked(10_000)
        val outcome = AtomicReference<Pair<Boolean, Throwable?>>()
        val starter =
            thread {
                val e = runCatching { revokt.start() }.exceptionOrNull()
                outcome.set(Thread.currentThread().isInterrupted to e)
            }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        starter.interrupt()
        starter.join(5_000)
        assertEquals(true to null, outcome.get())
    }

    @Test
    fun `close during the start wait lets start return, and awaits the in-flight task before closing the engine`() {
        val (revokt, entered) = blocked(10_000)
        val started = CountDownLatch(1)
        val starter =
            thread {
                revokt.start()
                started.countDown()
            }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        val closed = CountDownLatch(1)
        val closer =
            thread {
                revokt.close()
                closed.countDown()
            }
        assertTrue(started.await(5, TimeUnit.SECONDS), "start() returned once close() flipped")
        closer.join(300)
        assertTrue(closer.isAlive, "close() waits for the in-flight task")
        assertEquals(0, engine.closes)
        closer.interrupt()
        closer.join(300)
        assertTrue(closer.isAlive, "an interrupt does not cut close()'s wait short")
        released.countDown()
        closer.join(5_000)
        starter.join(5_000)
        assertFalse(closer.isAlive)
        assertEquals(0, closed.count, "close() returned without throwing")
        assertEquals(1, engine.closes)
    }

    @Test
    fun `a second close waits for the first to finish`() {
        val (revokt, entered) = blocked(0)
        revokt.start()
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        val first = thread { revokt.close() }
        first.join(300)
        assertTrue(first.isAlive, "the first close() waits for the in-flight task")
        val second = thread { revokt.close() }
        second.join(300)
        assertTrue(second.isAlive, "the second close() waits")
        released.countDown()
        second.join(5_000)
        first.join(5_000)
        assertFalse(second.isAlive)
        assertEquals(1, engine.closes)
    }

    @Test
    fun `close cancels a start task that is waiting, interrupting it, and returns once it ended`() {
        val entered = CountDownLatch(1)
        val interrupted = AtomicReference<Boolean>()
        val seed =
            ScriptedSeed({ headerSeed() }) {
                // The loader's first open only: the archive is opened again by the same load, which then goes on.
                if (Thread.currentThread().name.startsWith("revokt-loader-") && interrupted.get() == null) {
                    entered.countDown()
                    interrupted.set(runCatching { released.await() }.exceptionOrNull() is InterruptedException)
                }
            }
        val revokt = seedOnly(seed.source, Enforcement.OBSERVE).initialDataWaitMillis(0).open()
        revokt.start()
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        revokt.close()
        assertEquals(true, interrupted.get())
        assertEquals(1, engine.closes)
    }

    @Test
    fun `an engine close throw is rethrown after every other step, and a second close is a no-op`() {
        val (revokt, entered) = blocked(0)
        revokt.start()
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        released.countDown()
        engine.closeThrows = IllegalStateException("engine")
        val e = assertFailsWith<IllegalStateException> { revokt.close() }
        assertEquals("engine", e.message)
        val closed = assertFailsWith<IllegalStateException> { revokt.evaluator.evaluate(request()) }
        assertTrue("CLOSED" in closed.message.orEmpty())
        revokt.close()
        assertEquals(1, engine.closes)
    }

    @Test
    fun `use attaches an engine close throw as suppressed to the body's own`() {
        engine.closeThrows = IllegalStateException("engine")
        val revokt = bare().enforcement(Enforcement.OBSERVE).revocationEngine(engine).build()
        val body =
            assertFailsWith<IllegalArgumentException> {
                revokt.use {
                    it.start()
                    throw IllegalArgumentException("body")
                }
            }
        assertEquals("engine", body.suppressed.single().message)
        assertEquals(1, engine.closes)
    }

    @Test
    fun `a validate ERROR throws from start, leaves CREATED and starts no loader`() {
        val revokt = bare().open()
        repeat(2) {
            val e = assertFailsWith<IllegalStateException> { revokt.start() }
            assertTrue("NO_DATA_REJECTS_WITHOUT_LOCAL_DATA" in e.message.orEmpty(), e.message)
        }
        assertTrue(loaderThreads(revokt).isEmpty())
    }

    /** What [block] threw on its own thread, once [ended]. */
    private class Call(
        name: String,
        block: () -> Unit,
    ) {
        val failure = AtomicReference<Throwable?>()
        val thread: Thread = thread(name = name) { failure.set(runCatching(block).exceptionOrNull()) }

        fun ended(): Boolean {
            thread.join(30_000)
            return !thread.isAlive
        }
    }

    /**
     * The sole-seed configuration over a real seed ([TestSeed]) and [store], whose decode signals [at] in the engine's
     * `prepare` (or, with [afterActivate], once `activate` returned) and then waits for [released].
     */
    private fun heldDecode(
        at: CountDownLatch,
        afterPublish: Boolean = false,
        store: RevoktStorage = RevoktStorage.inMemory(),
        seed: ScriptedSeed = ScriptedSeed({ TestSeed.bytes }),
        trust: ScriptedTrust? = null,
        verifier: SignatureVerifier? = null,
        prepare: () -> Unit = {},
    ): Pair<Revokt, CountingEngine> {
        val hold = {
            at.countDown()
            released.await()
        }
        val counting =
            CountingEngine(
                onPrepare = {
                    if (!afterPublish) hold()
                    prepare()
                },
            )
        val builder = TestSeed.soleSeed(seed, counting).storage(store)
        trust?.let { builder.platformTrust = it }
        verifier?.let { builder.signatureVerifier(it) }
        val revokt = builder.build().also { opened += it }
        if (afterPublish) revokt.afterPublish { if (revokt.servedCrlite != null) hold() }
        return revokt to counting
    }

    /** Whether [store] is free again: another instance on it starts, which a held identity or lock would refuse. */
    private fun assertReleased(store: RevoktStorage) {
        val next = bare().enforcement(Enforcement.OBSERVE).storage(store).open(StubEngine())
        next.start()
        next.close()
    }

    @Test
    fun `fixture h a second start during the sole-seed decode ends as the first did, with one prepare call`() {
        for (fails in listOf(false, true)) {
            val decoding = CountDownLatch(1)
            val gate = CountDownLatch(1)
            val (revokt, counting) =
                heldDecode(decoding, prepare = {
                    gate.await()
                    check(!fails) { "prepare" }
                })
            released.countDown()
            val first = Call("first-start") { revokt.start() }
            assertTrue(decoding.await(30, TimeUnit.SECONDS))
            val interrupted = AtomicReference<Boolean?>()
            val second =
                Call("second-start") {
                    try {
                        revokt.start()
                    } finally {
                        interrupted.set(Thread.currentThread().isInterrupted)
                    }
                }
            // The second waits on STARTING, the lock free while the first decodes, uninterruptibly. Parked cannot tell
            // that wait from one on the lock itself; TrustManagerRegistryTest's reader row shows the lock is free.
            awaitParked(second.thread)
            second.thread.interrupt()
            awaitParked(second.thread)
            gate.countDown()
            assertTrue(first.ended() && second.ended())
            assertEquals(1, counting.prepares.get(), "fails=$fails: one decode, never a second")
            assertEquals(true, interrupted.get(), "the interrupt is kept")
            if (fails) {
                val e = first.failure.get()
                assertTrue(e is IllegalStateException && e.message.orEmpty().startsWith("SEED_UNREADABLE"), "$e")
                val again = second.failure.get()
                assertTrue(again is IllegalStateException, "$again")
                assertSame(e, again.cause, "the second throws because the first did")
                assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
            } else {
                assertNull(first.failure.get())
                assertNull(second.failure.get())
                assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
                assertNotNull(revokt.servedCrlite)
                assertEquals(0, counting.discards.get())
            }
        }
    }

    @Test
    fun `fixture h close during the sole-seed decode closes the prepared generation and start throws closed`() {
        val decoding = CountDownLatch(1)
        val store = RevoktStorage.inMemory()
        val (revokt, counting) = heldDecode(decoding, store = store)
        val starter = Call("decoding-start") { revokt.start() }
        assertTrue(decoding.await(30, TimeUnit.SECONDS))
        val closer = Call("closer") { revokt.close() }
        // close() flips, sets the cancel flag and waits for the decoding thread, unconditionally.
        awaitParked(closer.thread)
        assertEquals(RevoktLifecycle.CLOSED, revokt.lifecycleNow)
        assertEquals(0, counting.closes.get(), "the engine stays open while the decode runs")
        released.countDown()
        assertTrue(starter.ended() && closer.ended())
        val e = starter.failure.get()
        assertTrue(e is IllegalStateException && e.message == "closed", "$e")
        assertNull(closer.failure.get())
        assertEquals(1, counting.prepares.get())
        assertNull(revokt.servedCrlite, "outcome (i): never published")
        assertEquals(1, counting.discards.get(), "the prepared generation is closed")
        assertEquals(1, counting.closes.get())
        assertEquals(1, counting.discardsAtClose, "engine.close() ran once the decode thread had closed its generation")
        assertEquals(RevoktLifecycle.CLOSED, revokt.lifecycleNow)
        assertTrue(loaderThreads(revokt).isEmpty())
        assertReleased(store)
    }

    @Test
    fun `fixture h close after the decode published leaves the written generation, and start throws closed`() {
        val published = CountDownLatch(1)
        val store = RevoktStorage.inMemory()
        val (revokt, counting) = heldDecode(published, afterPublish = true, store = store)
        val starter = Call("decoding-start") { revokt.start() }
        assertTrue(published.await(30, TimeUnit.SECONDS))
        assertNotNull(revokt.servedCrlite, "outcome (ii): the decoder missed the flag")
        val closer = Call("closer") { revokt.close() }
        awaitParked(closer.thread)
        released.countDown()
        assertTrue(starter.ended() && closer.ended())
        val e = starter.failure.get()
        assertTrue(e is IllegalStateException && e.message == "closed", "$e")
        assertEquals(0, counting.discards.get())
        assertEquals(1, counting.closes.get())
        val names = store.backend.names()
        assertTrue(names.any { it.endsWith("/current") } && names.any { it.endsWith("updater.json") }, "$names")
        assertReleased(store)
    }

    @Test
    fun `fixture h a gap trust manager whose snapshot fails throws after the publish, and the retry decodes nothing`() {
        val decoding = CountDownLatch(1)
        val reads =
            java.util.concurrent.atomic
                .AtomicInteger()
        val trust =
            ScriptedTrust {
                when (reads.incrementAndGet()) {
                    // start()'s own index over the default delegate: none, so the gap instance builds its own.
                    1 -> emptyList()

                    2 -> error("the trust store is unavailable")

                    else -> listOf(TestPki.ca)
                }
            }
        val jca = JcaSignatureVerifier()
        val verifications = AtomicInteger()
        val verifier =
            object : SignatureVerifier by jca {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = jca.verify(sigAlg, spki, message, signature).also { verifications.incrementAndGet() }
            }
        val store = RevoktStorage.inMemory()
        val (revokt, counting) = heldDecode(decoding, store = store, trust = trust, verifier = verifier)
        val starter = Call("decoding-start") { revokt.start() }
        assertTrue(decoding.await(30, TimeUnit.SECONDS))
        // Created during the decode, in CREATED: no snapshot until start() builds one.
        val manager = revokt.trustManager
        released.countDown()
        assertTrue(starter.ended())
        val e = starter.failure.get()
        assertTrue(e is IllegalStateException && "unavailable" in e.stackTraceToString(), "$e")
        assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
        assertNotNull(revokt.servedCrlite, "outcome (iii): thrown after the publish")
        assertTrue(store.backend.names().any { it.endsWith("/current") }, "the stored generation is complete")
        assertNull(manager.anchors)
        val verified = verifications.get()
        assertTrue(verified > 0, "the decode verified the seed")
        revokt.start()
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
        assertNotNull(manager.anchors)
        assertEquals(1, counting.prepares.get(), "no second decode")
        // start() may return on initialDataWait's expiry: compare once the retry's start task has ended (nothing pending).
        kotlinx.coroutines.runBlocking {
            kotlinx.coroutines.withTimeout(30_000) {
                revokt.state.first { s ->
                    s.lifecycle == RevoktLifecycle.STARTED &&
                        s.dataStates.values.none { it.pending }
                }
            }
        }
        // The retry's attempt is its own (#567), but its seed's work is done: CRLite is live from the first attempt and a
        // seedFormat 1 archive carries no OneCRL part, so the retry checks the header afresh and reads no body.
        assertEquals(verified, verifications.get(), "no second seed verification")
    }

    @Test
    fun `start and close from the decoding thread throw while the factory lock is released`() {
        val thrown = ArrayList<Throwable?>()
        lateinit var revokt: Revokt
        val counting =
            CountingEngine({
                thrown += runCatching { revokt.start() }.exceptionOrNull()
                thrown += runCatching { revokt.close() }.exceptionOrNull()
            })
        revokt = TestSeed.soleSeed(ScriptedSeed({ TestSeed.bytes }), counting).build().also { opened += it }
        revokt.start()
        assertEquals(2, thrown.size)
        for (e in thrown) {
            assertTrue(e is IllegalStateException && "re-entrant" in e.message.orEmpty(), "$e")
        }
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
        assertEquals(0, counting.closes.get(), "the re-entrant close() closed nothing")
    }

    /** A started instance over [ScriptedTrust], under a policy that needs no data, and its engine. */
    private fun accepting(): Pair<Revokt, StubEngine> {
        val stub = StubEngine()
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .build()
        val builder = bare().enforcement(Enforcement.OBSERVE).policy(policy)
        builder.platformTrust = ScriptedTrust()
        val revokt = builder.open(stub)
        revokt.start()
        return revokt to stub
    }

    /**
     * A started instance over [ScriptedTrust] whose handshakes, on [handshake]'s thread, park at [point] until
     * [released]; [drainWaits] and [progress] count down when `close()`'s drain finds a handshake in flight.
     */
    private fun parkedHandshake(
        point: HandshakeGate.Point,
        parked: CountDownLatch,
        drainWaits: CountDownLatch,
        progress: CountDownLatch,
    ): Triple<Revokt, StubEngine, Call> {
        val (revokt, stub) = accepting()
        val manager = revokt.trustManager
        revokt.handshakeGate.probe = { p ->
            when {
                p == HandshakeGate.Point.DRAIN_WAITS -> {
                    drainWaits.countDown()
                    progress.countDown()
                }

                p == point && Thread.currentThread().name == "handshake" -> {
                    parked.countDown()
                    released.await()
                }
            }
        }
        val handshake = Call("handshake") { manager.checkServerTrusted(testChain, "UNKNOWN") }
        return Triple(revokt, stub, handshake)
    }

    @Test
    fun `close waits for an in-flight handshake before it releases the store and closes the engine`() {
        val parked = CountDownLatch(1)
        val drainWaits = CountDownLatch(1)
        val progress = CountDownLatch(1)
        val (revokt, stub, handshake) = parkedHandshake(HandshakeGate.Point.AFTER_STEP_0, parked, drainWaits, progress)
        assertTrue(parked.await(30, TimeUnit.SECONDS))
        val closer =
            Call("closer") {
                revokt.close()
                progress.countDown()
            }
        assertTrue(progress.await(30, TimeUnit.SECONDS))
        assertEquals(0, drainWaits.count, "close() waits in its drain for the handshake")
        assertEquals(0, stub.closes, "the engine is open while a handshake evaluates")
        released.countDown()
        assertTrue(handshake.ended() && closer.ended())
        assertNull(handshake.failure.get())
        assertEquals(1, stub.closes)
    }

    @Test
    fun `a handshake parked before its lifecycle read is in flight, so a racing close waits for it`() {
        // The handshake counts itself in flight before it reads the lifecycle (spec §5.1 close()): a count taken after
        // the read would let close() miss it.
        val parked = CountDownLatch(1)
        val drainWaits = CountDownLatch(1)
        val progress = CountDownLatch(1)
        val (revokt, stub, handshake) =
            parkedHandshake(
                HandshakeGate.Point.LIFECYCLE_READ,
                parked,
                drainWaits,
                progress,
            )
        assertTrue(parked.await(30, TimeUnit.SECONDS))
        val closer =
            Call("closer") {
                revokt.close()
                progress.countDown()
            }
        assertTrue(progress.await(30, TimeUnit.SECONDS))
        assertEquals(0, drainWaits.count, "close() waits for the parked handshake")
        released.countDown()
        assertTrue(handshake.ended() && closer.ended())
        assertNull(handshake.failure.get())
        assertEquals(1, revokt.counters().unevaluated.getValue(UnevaluatedReason.CLOSED), "it then read CLOSED")
        assertEquals(1, stub.closes)
    }

    @Test
    fun `close finishes while handshakes that began after the flip are still in flight`() {
        // One handshake in flight before close() (parked after step 0) and, once the drain waits for it, another that
        // begins after the flip and stays in flight (parked at its lifecycle read): a load that never lets the count
        // reach 0. close() waits for the first only.
        val drainWaits = CountDownLatch(1)
        val (revokt, stub) = accepting()
        val earlyParked = CountDownLatch(1)
        val earlyRelease = CountDownLatch(1)
        val lateParked = CountDownLatch(1)
        val manager = revokt.trustManager
        revokt.handshakeGate.probe = { p ->
            val name = Thread.currentThread().name
            when {
                p == HandshakeGate.Point.DRAIN_WAITS -> {
                    drainWaits.countDown()
                }

                p == HandshakeGate.Point.AFTER_STEP_0 && name == "early" -> {
                    earlyParked.countDown()
                    earlyRelease.await()
                }

                p == HandshakeGate.Point.LIFECYCLE_READ && name == "late" -> {
                    lateParked.countDown()
                    released.await()
                }
            }
        }
        val early = Call("early") { manager.checkServerTrusted(testChain, "UNKNOWN") }
        assertTrue(earlyParked.await(30, TimeUnit.SECONDS))
        val closed = CountDownLatch(1)
        val closer =
            Call("closer") {
                revokt.close()
                closed.countDown()
            }
        assertTrue(drainWaits.await(30, TimeUnit.SECONDS), "the drain waits for the early handshake")
        val late = Call("late") { manager.checkServerTrusted(testChain, "UNKNOWN") }
        assertTrue(lateParked.await(30, TimeUnit.SECONDS))
        earlyRelease.countDown()
        assertTrue(closed.await(30, TimeUnit.SECONDS), "close() returned with the late handshake still in flight")
        assertTrue(late.thread.isAlive)
        assertEquals(1, stub.closes)
        released.countDown()
        assertTrue(early.ended() && late.ended() && closer.ended())
        assertNull(late.failure.get(), "the late handshake read CLOSED: the platform verdict alone")
    }

    @Test
    fun `close from a thread with a handshake in flight throws instead of waiting for itself`() {
        // A listener on a direct executor runs on the handshake thread, inside the counted region.
        val (revokt, stub) = accepting()
        val thrown = AtomicReference<Throwable?>()
        revokt.addListener(
            object : dev.revokt.RevoktListener {
                override fun onVerdict(event: dev.revokt.RevoktEvent) {
                    thrown.set(runCatching { revokt.close() }.exceptionOrNull())
                }
            },
        ) { it.run() }
        revokt.trustManager.checkServerTrusted(testChain, "UNKNOWN")
        val e = thrown.get()
        assertTrue(e is IllegalStateException && "handshake in flight" in e.message.orEmpty(), "$e")
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow, "the refused close() did nothing")
        assertEquals(0, stub.closes)
        revokt.close()
        assertEquals(1, stub.closes)
    }
}
