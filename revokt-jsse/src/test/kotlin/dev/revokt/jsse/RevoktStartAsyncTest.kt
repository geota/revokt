// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLogger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.junit.jupiter.api.Timeout
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.ForkJoinWorkerThread
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.concurrent.withLock
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * `Revokt.startAsync()` (spec §4 `startAsync`, §5.1 "Lifecycle"): `start()` on a `revokt-start-<n>` daemon thread, its
 * end on the returned future, completed on the I/O executor; idempotent as `start()` is, and `close()` meets it as it
 * meets `start()`. The Android main thread's row is `RevoktStartAsyncMainThreadTest` (revokt-android, Robolectric).
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktStartAsyncTest {
    private val released = CountDownLatch(1)
    private val opened = ArrayList<Revokt>()
    private val io = Executors.newSingleThreadExecutor { Thread(it, "test-io").apply { isDaemon = true } }

    @AfterTest
    fun release() {
        released.countDown()
        opened.forEach { it.close() }
        io.shutdownNow()
    }

    private fun Revokt.Builder.open(engine: StubEngine = StubEngine()): Revokt =
        revocationEngine(engine).ioExecutor(io).build().also { opened += it }

    /** The live `revokt-start-<n>` threads; kotlinx's debug mode appends " @coroutine#k" while one runs a coroutine. */
    private fun startThreads(revokt: Revokt): List<Thread> {
        val name = "revokt-start-${revokt.config.sequence}"
        return Thread.getAllStackTraces().keys.filter { it.name == name || it.name.startsWith("$name ") }
    }

    private fun loaderThreads(revokt: Revokt): List<Thread> =
        Thread.getAllStackTraces().keys.filter { it.name == "revokt-loader-${revokt.config.sequence}" }

    /** What the future ended with: null for a normal completion, else the throwable `start()` threw. */
    private fun CompletableFuture<*>.failure(): Throwable? =
        try {
            get(30, TimeUnit.SECONDS)
            null
        } catch (e: ExecutionException) {
            e.cause
        }

    /**
     * A seed-only instance under OBSERVE that records the thread of the seed's first open (the header read, on
     * `start()`'s thread) and whose loader blocks in the seed's open until [released], uninterruptibly.
     */
    private class Blocked(
        released: CountDownLatch,
    ) {
        val headerOn = AtomicReference<Thread>()
        val headerThreads: MutableSet<Thread> = ConcurrentHashMap.newKeySet()
        val entered = CountDownLatch(1)
        val seed =
            ScriptedSeed({ headerSeed() }) {
                val current = Thread.currentThread()
                headerOn.compareAndSet(null, current)
                if (!current.name.startsWith("revokt-loader-")) headerThreads += current
                if (current.name.startsWith("revokt-loader-")) {
                    entered.countDown()
                    var interrupted = false
                    while (true) {
                        try {
                            released.await()
                            break
                        } catch (e: InterruptedException) {
                            interrupted = true
                        }
                    }
                    if (interrupted) current.interrupt()
                }
            }
    }

    private fun blocked(awaitMillis: Long): Pair<Revokt, Blocked> {
        val blocked = Blocked(released)
        val revokt =
            bare()
                .seed(blocked.seed.source)
                .enforcement(Enforcement.OBSERVE)
                .initialDataWaitMillis(awaitMillis)
                .open()
        return revokt to blocked
    }

    @Test
    fun `startAsync runs start on a revokt-start daemon thread, not the caller's nor a pool's, and returns at once`() {
        val (revokt, blocked) = blocked(10_000)
        val caller = Thread.currentThread()
        val began = System.nanoTime()
        val future = revokt.startAsync()
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began) < 1_000, "it returns before start() does")
        assertTrue(blocked.entered.await(5, TimeUnit.SECONDS))
        val starter = assertNotNull(blocked.headerOn.get(), "start()'s header read ran")
        assertTrue(starter !== caller)
        assertFalse(starter is ForkJoinWorkerThread, "never the common pool")
        assertEquals("revokt-start-${revokt.config.sequence}", starter.name)
        assertTrue(starter.isDaemon)
        assertFalse(future.isDone, "start() still waits for the start task")
        released.countDown()
        assertEquals(null, future.failure())
        starter.join(5_000)
        assertFalse(starter.isAlive, "the thread ends with its start()")
    }

    @Test
    fun `startAsync completes once start returned, STARTED, on the I-O executor`() {
        // initialDataWait is long, so start() returns only once the start task ends: after the stage below is attached.
        val (revokt, blocked) = blocked(10_000)
        val future = revokt.startAsync()
        val completedOn = AtomicReference<Thread>()
        val lifecycleThen = AtomicReference<RevoktLifecycle>()
        val ran = CountDownLatch(1)
        future.whenComplete { _, _ ->
            completedOn.set(Thread.currentThread())
            lifecycleThen.set(revokt.lifecycleNow)
            ran.countDown()
        }
        assertTrue(blocked.entered.await(5, TimeUnit.SECONDS))
        assertFalse(future.isDone, "start() waits for the held start task")
        released.countDown()
        // Waited on a latch, not get(): a thread blocked in get() may run a pending stage itself once the future is done.
        assertTrue(ran.await(30, TimeUnit.SECONDS))
        assertEquals(null, future.failure())
        assertEquals(RevoktLifecycle.STARTED, lifecycleThen.get())
        assertEquals("test-io", completedOn.get().name, "completed on the configured I/O executor")
    }

    @Test
    fun `startAsync fails with start's SEED_CHANNEL_MISMATCH, logged once at WARN, and leaves CREATED`() {
        val warnings = CopyOnWriteArrayList<Pair<String, Throwable?>>()
        val builder =
            bare()
                .seed(ScriptedSeed({ headerSeed(channel = "DEFAULT") }).source)
                .enforcement(Enforcement.OBSERVE)
        builder.logger =
            RevoktLogger { level, message, cause ->
                if (level == LogLevel.WARN && message.startsWith("startAsync")) warnings += message to cause
            }
        val revokt = builder.open()
        repeat(2) { n ->
            val e = revokt.startAsync().failure()
            assertTrue(e is IllegalStateException && e.message.orEmpty().startsWith("SEED_CHANNEL_MISMATCH"), "$e")
            assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
            // The attempt ends before it is logged, on the start thread.
            startThreads(revokt).forEach { it.join(5_000) }
            assertEquals(n + 1, warnings.size, "one WARN per failed attempt")
            assertSame(e, warnings.last().second)
        }
        assertTrue(loaderThreads(revokt).isEmpty())
    }

    @Test
    fun `startAsync from start's own thread fails at once with start's re-entrant ISE, never waiting for itself`() {
        // From the seed's header read, on the thread of start()'s seed steps: a blocking start()'s, then the start
        // thread's. start() throws there; a startAsync() whose thread waited for the caller's start() would never end.
        for (outer in listOf<(Revokt) -> Unit>({ it.start() }, { it.startAsync().failure()?.let { e -> throw e } })) {
            val inner = AtomicReference<CompletableFuture<*>>()
            lateinit var revokt: Revokt
            val seed =
                ScriptedSeed({ headerSeed() }) {
                    if (!Thread.currentThread().name.startsWith("revokt-loader-")) {
                        inner.compareAndSet(null, revokt.startAsync())
                    }
                }
            revokt = bare().seed(seed.source).enforcement(Enforcement.OBSERVE).open()
            outer(revokt)
            val future = assertNotNull(inner.get())
            assertTrue(future.isDone, "failed at the call, with no thread to wait for")
            val e = future.failure()
            assertTrue(e is IllegalStateException && "re-entrant" in e.message.orEmpty(), "$e")
            assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow, "the outer start went on")
        }
    }

    @Test
    fun `startAsync from a thread holding the factory lock fails at once with start's ISE and starts no thread`() {
        val revokt = bare().enforcement(Enforcement.OBSERVE).open()
        val future = revokt.lock.withLock { revokt.startAsync() }
        assertTrue(future.isDone, "failed at the call")
        val e = future.failure()
        assertTrue(e is IllegalStateException && "factory lock" in e.message.orEmpty(), "$e")
        assertTrue(startThreads(revokt).isEmpty())
        assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
        assertEquals(null, revokt.startAsync().failure(), "off the lock it starts")
    }

    @Test
    fun `concurrent first startAsync calls share one attempt on exactly one revokt-start thread`() {
        val callers = 32
        val headerHeld = CountDownLatch(1)
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (Thread.currentThread().name.startsWith("revokt-start-")) {
                    headerHeld.countDown()
                    released.await()
                }
            }
        val revokt =
            bare()
                .seed(seed.source)
                .enforcement(Enforcement.OBSERVE)
                .initialDataWaitMillis(0)
                .open()
        val gate = CyclicBarrier(callers)
        val futures = CopyOnWriteArrayList<CompletableFuture<*>>()
        val threads =
            (1..callers).map { i ->
                thread(name = "caller-$i") {
                    gate.await()
                    futures += revokt.startAsync()
                }
            }
        threads.forEach { it.join(30_000) }
        assertEquals(callers, futures.size)
        assertTrue(headerHeld.await(30, TimeUnit.SECONDS))
        assertEquals(1, startThreads(revokt).size, "one thread for every concurrent first call")
        assertEquals(callers, futures.toSet().size, "a fresh future per call")
        released.countDown()
        for (f in futures) assertEquals(null, f.failure())
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
    }

    @Test
    fun `startAsync in STARTED returns a completed future and starts no thread`() {
        val revokt = bare().enforcement(Enforcement.OBSERVE).open()
        revokt.start()
        val first = revokt.startAsync()
        val second = revokt.startAsync()
        assertTrue(first.isDone && second.isDone)
        assertEquals(null, first.failure())
        assertTrue(first !== second, "a fresh future per call")
        assertTrue(startThreads(revokt).isEmpty(), "no revokt-start thread")
    }

    @Test
    fun `a startAsync while the first's start waits for the start task completes at once, with one header read`() {
        val (revokt, blocked) = blocked(10_000)
        val first = revokt.startAsync()
        assertTrue(blocked.entered.await(5, TimeUnit.SECONDS))
        // The loader may enter the start task before start() flips to STARTED: wait for the flip.
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (revokt.lifecycleNow != RevoktLifecycle.STARTED) {
            check(System.nanoTime() < deadline) { "start() never flipped to STARTED" }
            Thread.sleep(5)
        }
        val second = revokt.startAsync()
        assertTrue(second.isDone, "STARTED: as start() returns at once, without waiting")
        assertFalse(first.isDone)
        released.countDown()
        assertEquals(null, first.failure())
        assertEquals(null, second.failure())
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
        assertEquals(1, blocked.headerThreads.size, "one start: never a header read on a second thread")
    }

    /** The sole-seed configuration whose decode signals [decoding] in `prepare`, waits on [gate], throws if [fails]. */
    private fun heldDecode(
        decoding: CountDownLatch,
        gate: CountDownLatch,
        fails: Boolean,
    ): Pair<Revokt, CountingEngine> {
        val counting =
            CountingEngine(onPrepare = {
                decoding.countDown()
                gate.await()
                check(!fails) { "prepare" }
            })
        val revokt = TestSeed.soleSeed(ScriptedSeed({ TestSeed.bytes }), counting).ioExecutor(io).build()
        opened += revokt
        return revokt to counting
    }

    @Test
    fun `a second startAsync during the first's decode gets a future of the same attempt, one thread, one decode`() {
        for (fails in listOf(false, true)) {
            val decoding = CountDownLatch(1)
            val gate = CountDownLatch(1)
            val (revokt, counting) = heldDecode(decoding, gate, fails)
            val first = revokt.startAsync()
            assertTrue(decoding.await(30, TimeUnit.SECONDS))
            val second = revokt.startAsync()
            assertTrue(first !== second, "a fresh future per call")
            assertEquals(1, startThreads(revokt).size, "fails=$fails: the second call starts no thread")
            gate.countDown()
            val e = first.failure()
            val again = second.failure()
            assertEquals(1, counting.prepares.get(), "fails=$fails: one decode, never a second")
            if (fails) {
                assertTrue(e is IllegalStateException && e.message.orEmpty().startsWith("SEED_UNREADABLE"), "$e")
                assertSame(e, again, "the same attempt's throwable")
                assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
                // The attempt is over: a call now starts afresh, as a start() after a failed one does.
                assertTrue(revokt.startAsync().failure() is IllegalStateException)
                assertEquals(2, counting.prepares.get(), "a retry decodes again")
            } else {
                assertEquals(null, e)
                assertEquals(null, again)
                assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
            }
        }
    }

    @Test
    fun `a startAsync during a blocking start's decode ends as that start did, with one decode`() {
        for (fails in listOf(false, true)) {
            val decoding = CountDownLatch(1)
            val gate = CountDownLatch(1)
            val (revokt, counting) = heldDecode(decoding, gate, fails)
            val blocking = AtomicReference<Throwable?>()
            val starter =
                thread(name = "blocking-start") {
                    blocking.set(runCatching { revokt.start() }.exceptionOrNull())
                }
            assertTrue(decoding.await(30, TimeUnit.SECONDS))
            val async = revokt.startAsync()
            // Its start() waits on STARTING, the lock free while the blocking start decodes.
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (startThreads(revokt).isEmpty()) {
                check(System.nanoTime() < deadline) { "the revokt-start thread never ran" }
                Thread.sleep(5)
            }
            startThreads(revokt).forEach(::awaitParked)
            gate.countDown()
            starter.join(30_000)
            val again = async.failure()
            assertEquals(1, counting.prepares.get(), "fails=$fails: one decode, never a second")
            if (fails) {
                val e = blocking.get()
                assertTrue(e is IllegalStateException && e.message.orEmpty().startsWith("SEED_UNREADABLE"), "$e")
                assertTrue(again is IllegalStateException, "$again")
                assertSame(e, again.cause, "it fails because the blocking start did, as a second start() does")
            } else {
                assertEquals(null, blocking.get())
                assertEquals(null, again)
            }
        }
    }

    @Test
    fun `close while startAsync's start waits for the start task completes it normally, CLOSED, readyFuture failed`() {
        val (revokt, blocked) = blocked(10_000)
        val future = revokt.startAsync()
        assertTrue(blocked.entered.await(5, TimeUnit.SECONDS))
        val closer = thread(name = "closer") { revokt.close() }
        assertEquals(null, future.failure(), "start() returned once close() flipped")
        assertEquals(RevoktLifecycle.CLOSED, revokt.lifecycleNow)
        assertTrue(closer.isAlive, "close() waits for the in-flight start task")
        released.countDown()
        closer.join(5_000)
        assertFalse(closer.isAlive)
        assertTrue(startThreads(revokt).isEmpty(), "no revokt-start thread outlives close()")
        val ready = assertFailsWith<ExecutionException> { revokt.readyFuture().get(5, TimeUnit.SECONDS) }
        assertTrue(ready.cause is IllegalStateException && ready.cause?.message == "closed", "${ready.cause}")
    }

    @Test
    fun `close returns only once the start thread has ended, even when that thread is still busy`() {
        // An inline collector runs on the publishing thread: the start thread, at start()'s STARTED publish. Held there,
        // the start thread is alive while close() runs, which must wait for it.
        val (revokt, _) = blocked(0)
        val inCollector = CountDownLatch(1)
        val collectorRelease = CountDownLatch(1)

        @Suppress("InjectDispatcher") // The inline dispatcher is the point of the test.
        val collector =
            CoroutineScope(Dispatchers.Unconfined).launch {
                revokt.state.collect { s ->
                    val onStarter = Thread.currentThread().name.startsWith("revokt-start-")
                    if (s.lifecycle == RevoktLifecycle.STARTED && onStarter) {
                        inCollector.countDown()
                        collectorRelease.await()
                    }
                }
            }
        try {
            val future = revokt.startAsync()
            assertTrue(inCollector.await(30, TimeUnit.SECONDS))
            released.countDown()
            val closer = thread(name = "closer") { revokt.close() }
            closer.join(500)
            assertTrue(closer.isAlive, "close() waits for the busy start thread")
            assertEquals(1, startThreads(revokt).size)
            collectorRelease.countDown()
            closer.join(30_000)
            assertFalse(closer.isAlive)
            assertTrue(startThreads(revokt).isEmpty(), "no revokt-start thread outlives close()")
            assertEquals(null, future.failure(), "start() returned normally, as a blocking one would")
        } finally {
            collectorRelease.countDown()
            collector.cancel()
        }
    }

    /**
     * An instance whose start thread, once it has published `STARTED`, runs [onStarter] in an inline collector: alive,
     * with `start()` all but over. [release] lets everything go.
     */
    private inner class BusyStarter(
        onStarter: (Revokt) -> Unit = {},
    ) {
        val revokt: Revokt = blocked(0).first
        private val inCollector = CountDownLatch(1)
        private val collectorRelease = CountDownLatch(1)

        @Suppress("InjectDispatcher") // The inline dispatcher is the point: the collector runs on the start thread.
        private val collector =
            CoroutineScope(Dispatchers.Unconfined).launch {
                revokt.state.collect { s ->
                    val here = Thread.currentThread().name.startsWith("revokt-start-")
                    if (s.lifecycle == RevoktLifecycle.STARTED && here) {
                        inCollector.countDown()
                        collectorRelease.await()
                        onStarter(revokt)
                    }
                }
            }
        val future: CompletableFuture<*> = revokt.startAsync()

        init {
            assertTrue(inCollector.await(30, TimeUnit.SECONDS), "the start thread is in the collector")
            released.countDown()
        }

        /** A `close()` on its own thread, once it waits: for the start thread, the loader having ended. */
        fun closer(name: String): Thread =
            thread(name = name) { revokt.close() }.also { closer ->
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
                while (revokt.state.value.lifecycle != RevoktLifecycle.CLOSED) {
                    check(System.nanoTime() < deadline) { "close() did not publish CLOSED" }
                    Thread.sleep(5)
                }
                closer.join(300)
            }

        fun release() {
            collectorRelease.countDown()
            future.failure()
            collector.cancel()
        }
    }

    @Test
    fun `every close, a concurrent second one too, returns only once the start thread has ended`() {
        val busy = BusyStarter()
        val closers = listOf("closer-a", "closer-b").map(busy::closer)
        try {
            for (closer in closers) assertTrue(closer.isAlive, "${closer.name} waits for the busy start thread")
        } finally {
            busy.release()
        }
        for (closer in closers) {
            closer.join(30_000)
            assertFalse(closer.isAlive, closer.name)
        }
        assertTrue(startThreads(busy.revokt).isEmpty())
        assertEquals(null, busy.future.failure())
    }

    @Test
    fun `a close from the start thread while another close waits for that thread returns, deadlocking neither`() {
        val reentered = CountDownLatch(1)
        val busy =
            BusyStarter {
                it.close()
                reentered.countDown()
            }
        val closer = busy.closer("closer")
        assertTrue(closer.isAlive)
        busy.release()
        assertTrue(reentered.await(10, TimeUnit.SECONDS), "the start thread's own close() returned")
        closer.join(30_000)
        assertFalse(closer.isAlive)
        assertTrue(startThreads(busy.revokt).isEmpty())
    }

    @Test
    fun `startAsync after close fails even while the closed attempt's start thread is still busy`() {
        val busy = BusyStarter()
        busy.closer("closer")
        try {
            val e = busy.revokt.startAsync().failure()
            assertTrue(e is IllegalStateException && "closed" in e.message.orEmpty(), "$e")
            assertEquals(1, startThreads(busy.revokt).size, "no second thread")
            assertFalse(busy.future.isDone, "the first attempt is still in flight")
        } finally {
            busy.release()
        }
        assertEquals(null, busy.future.failure(), "the first attempt still ends as its start() does")
    }

    /** Runs [body] with an `InheritableThreadLocal` set whose `childValue` throws [refused]: no thread is constructed. */
    private fun refusingThreads(
        refused: Throwable,
        body: () -> Unit,
    ) {
        // The I/O executor's thread exists before the thread-local does, so only the start thread's construction fails.
        io.submit {}.get(10, TimeUnit.SECONDS)
        val local =
            object : InheritableThreadLocal<String>() {
                override fun childValue(parentValue: String?): String? = throw refused
            }
        local.set("caller")
        try {
            body()
        } finally {
            local.remove()
        }
    }

    /** An OBSERVE instance whose logger runs [onFailure] at each `startAsync` warning, given the instance. */
    private fun loggingFailures(onFailure: (Revokt) -> Unit): Revokt {
        val self = AtomicReference<Revokt>()
        val builder = bare().enforcement(Enforcement.OBSERVE)
        builder.logger = RevoktLogger { _, message, _ -> if (message.startsWith("startAsync")) onFailure(self.get()) }
        return builder.open().also(self::set)
    }

    @Test
    fun `a start thread that cannot be constructed fails that call's future, and a later call starts afresh`() {
        val refused = IllegalStateException("childValue")
        val revokt = bare().enforcement(Enforcement.OBSERVE).open()
        refusingThreads(refused) {
            assertSame(refused, revokt.startAsync().failure())
            assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
            assertTrue(startThreads(revokt).isEmpty())
        }
        assertEquals(null, revokt.startAsync().failure())
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
    }

    @Test
    fun `a logger that throws a fatal error at a failed construction leaves no attempt behind`() {
        val revokt = loggingFailures { throw InternalError("logger") }
        refusingThreads(IllegalStateException("childValue")) {
            assertFailsWith<InternalError>("a fatal error of the logger propagates") { revokt.startAsync() }
        }
        assertEquals(null, revokt.startAsync().failure(), "a later call starts afresh")
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
    }

    @Test
    fun `a logger that throws a fatal error at a failed start leaves the attempt's future failed with the start's`() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, _ -> } // The logger's own error, on the start thread.
        try {
            val builder =
                bare()
                    .seed(ScriptedSeed({ headerSeed(channel = "DEFAULT") }).source)
                    .enforcement(Enforcement.OBSERVE)
            builder.logger =
                RevoktLogger { _, message, _ -> if (message.startsWith("startAsync")) throw InternalError("logger") }
            val revokt = builder.open()
            repeat(2) {
                val e = revokt.startAsync().failure()
                assertTrue(e is IllegalStateException && e.message.orEmpty().startsWith("SEED_CHANNEL_MISMATCH"), "$e")
                startThreads(revokt).forEach { it.join(5_000) }
            }
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(previous)
        }
    }

    @Test
    fun `a logger that calls startAsync back gets the failure it is logging, with no attempt and no second warning`() {
        val answers = CopyOnWriteArrayList<CompletableFuture<*>>()
        val revokt = loggingFailures { answers += it.startAsync() }
        val refused = IllegalStateException("childValue")
        refusingThreads(refused) { assertSame(refused, revokt.startAsync().failure()) }
        assertSame(refused, answers.single().failure())
        assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
        revokt.close()
        val closed = revokt.startAsync().failure()
        assertEquals(2, answers.size)
        assertSame(closed, answers.last().failure())
    }

    @Test
    fun `a close from the logger of a startAsync after close waits for a start thread that still has to end`() {
        val inExecutor = CountDownLatch(1)
        val executorRelease = CountDownLatch(1)
        val self = AtomicReference<Revokt>()
        val builder = bare().enforcement(Enforcement.OBSERVE)
        builder.logger = RevoktLogger { _, message, _ -> if (message.startsWith("startAsync")) self.get().close() }
        // The start thread hands its future's completion to this executor once its attempt is over: held there, it is
        // alive with no attempt in flight.
        val holding =
            Executor { task ->
                if (Thread.currentThread().name.startsWith("revokt-start-")) {
                    inExecutor.countDown()
                    executorRelease.await()
                }
                io.execute(task)
            }
        // Not in [opened]: were this to deadlock, the clean-up's close() would hang too.
        val revokt =
            builder
                .revocationEngine(StubEngine())
                .ioExecutor(holding)
                .build()
                .also(self::set)
        val future = revokt.startAsync()
        assertTrue(inExecutor.await(30, TimeUnit.SECONDS))
        val closer = thread(name = "closer", isDaemon = true) { revokt.close() }
        // CLOSED is published once all but the wait for the start thread is done.
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (revokt.state.value.lifecycle != RevoktLifecycle.CLOSED) {
            check(System.nanoTime() < deadline) { "close() did not publish CLOSED" }
            Thread.sleep(5)
        }
        val late = AtomicReference<Throwable?>()
        val caller = thread(name = "caller", isDaemon = true) { late.set(revokt.startAsync().failure()) }
        awaitParked(caller)
        executorRelease.countDown()
        for (t in listOf(caller, closer)) {
            t.join(10_000)
            assertFalse(t.isAlive, "${t.name} does not deadlock with the start thread")
        }
        assertTrue(late.get() is IllegalStateException, "${late.get()}")
        assertEquals(null, future.failure())
        assertTrue(startThreads(revokt).isEmpty())
    }

    @Test
    fun `a throw on the start thread goes to the future, never to the default uncaught-exception handler`() {
        // A VirtualMachineError, which revokt never absorbs: start() rethrows it.
        class Boom : VirtualMachineError("boom")
        val uncaught = AtomicReference<Throwable?>()
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught.set(e) }
        try {
            // The default delegate's anchors, read in start()'s anchor step on the start thread, throw it.
            val builder = bare().enforcement(Enforcement.OBSERVE)
            builder.platformTrust = FakePlatformTrust { throw Boom() }
            val revokt = builder.open()
            val e = revokt.startAsync().failure()
            assertTrue(generateSequence(e) { it.cause }.any { it is Boom }, "$e")
            startThreads(revokt).forEach { it.join(5_000) }
            assertEquals(null, uncaught.get())
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(previous)
        }
    }

    @Test
    fun `close during startAsync's sole-seed decode fails it with closed`() {
        val decoding = CountDownLatch(1)
        val counting =
            CountingEngine(onPrepare = {
                decoding.countDown()
                released.await()
            })
        val revokt = TestSeed.soleSeed(ScriptedSeed({ TestSeed.bytes }), counting).ioExecutor(io).build()
        opened += revokt
        val future = revokt.startAsync()
        assertTrue(decoding.await(30, TimeUnit.SECONDS))
        val closer = thread(name = "closer") { revokt.close() }
        awaitParked(closer)
        assertFalse(future.isDone, "the decode still runs")
        released.countDown()
        val e = future.failure()
        assertTrue(e is IllegalStateException && e.message == "closed", "$e")
        closer.join(30_000)
        assertFalse(closer.isAlive)
        assertTrue(startThreads(revokt).isEmpty(), "no revokt-start thread outlives close()")
        assertEquals(1, counting.closes.get())
    }

    @Test
    fun `startAsync after close fails as start does, and a closed CREATED instance starts nothing`() {
        val revokt = bare().enforcement(Enforcement.OBSERVE).open()
        revokt.close()
        val e = revokt.startAsync().failure()
        assertTrue(e is IllegalStateException && "closed" in e.message.orEmpty(), "$e")
        assertTrue(loaderThreads(revokt).isEmpty())
        assertTrue(startThreads(revokt).isEmpty(), "CLOSED: no revokt-start thread")
        // It does not try to make one either, so a caller whose threads cannot be made gets the same answer.
        refusingThreads(IllegalStateException("childValue")) {
            val refused = revokt.startAsync().failure()
            assertTrue(refused is IllegalStateException && "closed" in refused.message.orEmpty(), "$refused")
        }
    }

    @Test
    fun `cancelling startAsync's future touches only that future, never the start`() {
        val (revokt, blocked) = blocked(10_000)
        val future = revokt.startAsync()
        assertTrue(blocked.entered.await(5, TimeUnit.SECONDS))
        assertTrue(future.cancel(true))
        released.countDown()
        val again = revokt.startAsync()
        assertEquals(null, again.failure())
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
        assertEquals(1, blocked.headerThreads.size, "one start, whose header read the cancel did not stop")
    }
}
