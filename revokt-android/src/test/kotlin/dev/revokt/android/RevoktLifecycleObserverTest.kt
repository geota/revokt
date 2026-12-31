// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import android.content.Context
import android.os.Looper
import android.util.Log
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.test.platform.app.InstrumentationRegistry
import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLogger
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.LooperMode
import org.robolectric.shadows.ShadowLog
import java.io.ByteArrayInputStream
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.time.Clock
import kotlin.time.Instant
import org.junit.Rule as JUnitRule

/**
 * The §5.2 lifecycle observer (docs/spec/android.md "The lifecycle observer"), the `RevoktLifecycleObserverTest` row of
 * test-plan.md "0.3 Android, OkHttp and Ktor rows" [Robolectric]. The instances sync from data/seed's test-signed fixture
 * ([FixtureFeed]) at its recorded clock reading; the observer runs its work inline ([inline]) except in the rows about
 * the `revokt-observer` thread itself, so each row reads the outcome once `onStart` returns. A row's own `syncIfDue()`
 * after the observer's joins the observer's sync or, once that ended, is gated the same way, so it waits for it.
 *
 * The main looper runs on its own thread, as on a device (`INSTRUMENTATION_TEST`), since the JUnit 4 `Timeout` rule runs
 * each test on a thread of its own (B61): the registration rows reach the main thread through [onMain].
 */
@RunWith(RobolectricTestRunner::class)
@LooperMode(LooperMode.Mode.INSTRUMENTATION_TEST)
class RevoktLifecycleObserverTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    private val hour = 3_600_000L
    private val context: Context = RuntimeEnvironment.getApplication()
    private val opened = ArrayList<Revokt>()
    private val clock = FakeClock(FixtureFeed.nowMillis)
    private val feed = FixtureFeed.Feed()
    private val inline = Executor { it.run() }
    private val owner = ProcessLifecycleOwner.get()

    private class FakeClock(
        @Volatile var millis: Long,
    ) : Clock {
        override fun now(): Instant = Instant.fromEpochMilliseconds(millis)
    }

    @Before
    fun clearLog() {
        ShadowLog.clear()
    }

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    /** A `CREATED` instance over the fixture's source and [feed], no seed, on [storage]. */
    private fun created(storage: RevoktStorage = RevoktStorage.inMemory()): Revokt =
        Revokt
            .builder()
            .channel(CrliteChannel.COMPAT)
            .seed(SeedSource.none())
            .remoteSettings(FixtureFeed.remoteSettings)
            .http(feed)
            .enforcement(Enforcement.OBSERVE)
            .storage(storage)
            .also { it.clock = clock }
            .build()
            .also { opened += it }

    private fun observer(provider: Revokt.Provider): RevoktLifecycleObserver =
        RevoktLifecycleObserver(provider, inline, RevoktAndroid.logger())

    /** The gated sync's end as a row's own call sees it, after the observer's (see the class comment). */
    private fun Revokt.gated(): SyncResult? = syncIfDue().get(30, TimeUnit.SECONDS)

    /** Waits until the instance has a `lastSync`, and returns it. */
    private fun Revokt.awaitLastSync(): SyncResult {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (true) {
            state.value.lastSync?.let { return it }
            check(System.nanoTime() < deadline) { "no sync ended" }
            Thread.sleep(5)
        }
    }

    /** The observer's `revokt` lines logged at `WARN` (the instance's own lines, such as `SEED_UNREADABLE`, left out). */
    private fun warnings(): List<String> =
        ShadowLog
            .getLogsForTag("revokt")
            .filter { it.type == Log.WARN && it.msg.startsWith("lifecycle observer:") }
            .map { it.msg }

    /** The stored `updater.json` of the `noBackup` store [name]. */
    private fun updaterJson(name: String): ByteArray =
        File(context.noBackupFilesDir, name).walk().first { it.name == "updater.json" }.readBytes()

    @Test
    fun `onStart hands the work to one revokt-observer daemon thread and returns at once`() {
        val release = CountDownLatch(1)
        val ran = CountDownLatch(2)
        val threads = ArrayList<Thread>()
        val provider =
            Revokt.Provider {
                synchronized(threads) { threads += Thread.currentThread() }
                release.await(30, TimeUnit.SECONDS)
                ran.countDown()
                error("no instance in this row")
            }
        // The production executor: two observers, as two syncOnForeground calls make.
        RevoktLifecycleObserver(provider).onStart(owner)
        RevoktLifecycleObserver(provider).onStart(owner)
        assertEquals("onStart returned while the provider is still held", 2L, ran.count)
        release.countDown()
        assertTrue(ran.await(30, TimeUnit.SECONDS))
        assertEquals(2, threads.size)
        assertSame("one thread per process, so a second foreground queues behind the first", threads[0], threads[1])
        assertEquals("revokt-observer", threads[0].name)
        assertTrue(threads[0].isDaemon)
        assertNotSame(Looper.getMainLooper().thread, threads[0])
    }

    @Test
    fun `onStart starts a CREATED instance and syncs once`() {
        val revokt = created()
        observer { revokt }.onStart(owner)
        assertEquals(RevoktLifecycle.STARTED, revokt.state.value.lifecycle)
        assertEquals(SyncOutcome.INSTALLED, revokt.awaitLastSync().outcome)
        assertNull("the success closes the gate", revokt.gated())
        assertEquals("the start task's first sync, which the observer's joined", 1, feed.syncs.get())
        assertEquals(emptyList<String>(), warnings())
    }

    @Test
    fun `a second onStart within POLL_INTERVAL - 1 h of the success fetches nothing, and a later one syncs`() {
        val revokt = created(AndroidStorage.noBackup(context, "observer"))
        val observer = observer { revokt }
        observer.onStart(owner)
        val success = revokt.awaitLastSync()
        assertNull(revokt.gated())
        val written = updaterJson("observer")
        clock.millis += 5 * hour - 60_000
        observer.onStart(owner)
        assertNull(revokt.gated())
        assertEquals("nothing fetched", 1, feed.syncs.get())
        assertSame("lastSync unchanged", success, revokt.state.value.lastSync)
        assertTrue("nothing written", written.contentEquals(updaterJson("observer")))
        clock.millis += 2 * 60_000
        observer.onStart(owner)
        val later = revokt.gated()
        assertEquals("past the window the foreground syncs", SyncOutcome.UNCHANGED, later?.outcome)
        assertEquals(2, feed.syncs.get())
    }

    @Test
    fun `an onStart during the start task queues behind it, one fetch`() {
        val revokt = created()
        val hold = CountDownLatch(1)
        feed.hold = hold
        val app = thread(name = "app-start") { revokt.start() }
        assertTrue(feed.entered.await(30, TimeUnit.SECONDS))
        observer { revokt }.onStart(owner)
        hold.countDown()
        app.join(30_000)
        assertEquals(SyncOutcome.INSTALLED, revokt.awaitLastSync().outcome)
        assertNull(revokt.gated())
        assertEquals(1, feed.syncs.get())
    }

    @Test
    fun `under a persisted backoff with no success an onStart is SKIPPED with BACKOFF and fetches nothing`() {
        val revokt = created()
        val observer = observer { revokt }
        feed.fail = true
        // The start task's sync is held in its fetch until onStart returns, so the observer's syncIfDue joins it. Once
        // that sync had ended, the call would queue a sync of its own, SKIPPED by the new backoff, which could replace
        // the FAILED lastSync before it is read.
        val hold = CountDownLatch(1)
        feed.hold = hold
        observer.onStart(owner)
        hold.countDown()
        assertEquals(SyncOutcome.FAILED, revokt.awaitLastSync().outcome)
        assertEquals(1, feed.syncs.get())
        feed.fail = false
        clock.millis += 60_000
        observer.onStart(owner)
        val skipped = revokt.gated()
        assertEquals(SyncOutcome.SKIPPED to SyncStopReason.BACKOFF, skipped?.outcome to skipped?.stopReason)
        assertEquals("nothing fetched", 1, feed.syncs.get())
    }

    @Test
    fun `a provider that throws is logged at WARN and no sync runs`() {
        observer { throw IllegalStateException("no instance yet") }.onStart(owner)
        assertEquals(1, warnings().size)
        assertTrue(warnings()[0], warnings()[0].contains("no instance yet"))
        assertEquals(0, feed.syncs.get())
    }

    /** The observer's lines, by level, from a logger that records them. */
    private class Recorded : RevoktLogger {
        val lines = CopyOnWriteArrayList<Pair<LogLevel, String>>()

        override fun log(
            level: LogLevel,
            message: String,
            cause: Throwable?,
        ) {
            lines += level to message
        }

        fun levels(): List<LogLevel> = lines.map { it.first }
    }

    @Test
    fun `a start that throws is logged at WARN, again at DEBUG while it keeps failing, and no sync runs`() {
        val store = AndroidStorage.noBackup(context, "taken")
        val first = created(store)
        first.start()
        first.awaitLastSync()
        val syncs = feed.syncs.get()
        // A second instance on one store throws from start() (spec §5.1), and stays CREATED.
        val second = created(AndroidStorage.noBackup(context, "taken"))
        val log = Recorded()
        val observer = RevoktLifecycleObserver({ second }, inline, log)
        observer.onStart(owner)
        assertEquals(RevoktLifecycle.CREATED, second.state.value.lifecycle)
        assertEquals(listOf(LogLevel.WARN), log.levels())
        assertTrue(log.lines[0].second, log.lines[0].second.contains("start()"))
        observer.onStart(owner)
        assertEquals("the same instance failing again", listOf(LogLevel.WARN, LogLevel.DEBUG), log.levels())
        assertEquals(syncs, feed.syncs.get())
    }

    @Test
    fun `a closed instance is logged at WARN once and skipped, and the next foreground syncs a fresh one`() {
        val closed = created().also { it.close() }
        val next = AtomicReference(closed)
        val log = Recorded()
        val observer = RevoktLifecycleObserver({ next.get() }, inline, log)
        observer.onStart(owner)
        observer.onStart(owner)
        assertEquals("WARN once per instance, then DEBUG", listOf(LogLevel.WARN, LogLevel.DEBUG), log.levels())
        assertEquals(0, feed.syncs.get())
        val fresh = created()
        next.set(fresh)
        observer.onStart(owner)
        assertEquals(SyncOutcome.INSTALLED, fresh.awaitLastSync().outcome)
        assertEquals(2, log.lines.size)
        // A failure after a foreground that succeeded is a WARN again, on the same instance or another.
        fresh.close()
        observer.onStart(owner)
        assertEquals(listOf(LogLevel.WARN, LogLevel.DEBUG, LogLevel.WARN), log.levels())
    }

    @Test
    fun `the observer's start during the app's sole-seed decode waits for it, one decode, and ends as it did`() {
        for (fails in listOf(false, true)) {
            ShadowLog.clear()
            val syncs = feed.syncs.get()
            val decoding = CountDownLatch(1)
            val gate = CountDownLatch(1)
            val engine =
                PrepareHook({
                    decoding.countDown()
                    gate.await()
                    check(!fails) { "prepare" }
                })
            // The sole-seed ENFORCE configuration (spec §4 S bullet): start() decodes the seed on its own thread with
            // the factory lock released, the STARTING window (§5.1).
            val revokt =
                Revokt
                    .builder()
                    .channel(CrliteChannel.COMPAT)
                    .seed(SeedSource.of { ByteArrayInputStream(FixtureFeed.seed) })
                    .remoteSettings(FixtureFeed.remoteSettings)
                    .http(feed)
                    .enforcement(Enforcement.ENFORCE)
                    .revocationEngine(engine)
                    .storage(RevoktStorage.inMemory())
                    .also { it.clock = clock }
                    .build()
                    .also { opened += it }
            val appFailure = AtomicReference<Throwable?>()
            val app = thread(name = "app-start") { appFailure.set(runCatching { revokt.start() }.exceptionOrNull()) }
            assertTrue(decoding.await(30, TimeUnit.SECONDS))
            assertEquals("the app's start() is in its decode", RevoktLifecycle.CREATED, revokt.state.value.lifecycle)
            val foreground = thread(name = "foreground") { observer { revokt }.onStart(owner) }
            awaitParked(foreground)
            gate.countDown()
            app.join(30_000)
            foreground.join(30_000)
            assertFalse(app.isAlive || foreground.isAlive)
            assertEquals("fails=$fails: one decode, never a second", 1, engine.prepares.get())
            if (fails) {
                assertTrue("${appFailure.get()}", appFailure.get() is IllegalStateException)
                assertEquals(RevoktLifecycle.CREATED, revokt.state.value.lifecycle)
                assertEquals("the observer's start() threw as the app's did", 1, warnings().size)
                assertEquals("no sync", syncs, feed.syncs.get())
            } else {
                assertNull(appFailure.get())
                assertEquals(RevoktLifecycle.STARTED, revokt.state.value.lifecycle)
                assertEquals(emptyList<String>(), warnings())
                // CRLite UNCHANGED; OneCRL, which a seedFormat 1 seed does not carry, and the intermediates and the
                // log list, which no seed carries, INSTALLED (onecrl.md §2, spec §7.4, ct-logs.md).
                val first = revokt.awaitLastSync()
                assertEquals(
                    SyncOutcome.INSTALLED to setOf(Dataset.ONECRL, Dataset.INTERMEDIATES, Dataset.CT_LOGS),
                    first.outcome to first.installed.keys,
                )
                assertNull(revokt.gated())
                assertEquals("the start task's first sync, joined", syncs + 1, feed.syncs.get())
            }
        }
    }

    /** Runs [block] on the main thread and returns its value. */
    private fun <T> onMain(block: () -> T): T {
        val result = AtomicReference<T>()
        InstrumentationRegistry.getInstrumentation().runOnMainSync { result.set(block()) }
        return result.get()
    }

    private val registry: LifecycleRegistry get() = owner.lifecycle as LifecycleRegistry

    /**
     * Holds the main thread on [gate] from a `hold-main` thread, and returns that thread once the main thread is in the
     * hold, so a post made after this returns queues until [gate] opens.
     */
    private fun holdMain(gate: CountDownLatch): Thread {
        val holding = CountDownLatch(1)
        val held =
            thread(name = "hold-main") {
                onMain {
                    holding.countDown()
                    gate.await(30, TimeUnit.SECONDS)
                }
            }
        assertTrue("the main thread is held", holding.await(30, TimeUnit.SECONDS))
        return held
    }

    /**
     * Whether the main looper's queue has no message due. Read from another thread, `ShadowLooper.isIdle` is also false
     * while the main thread runs a message, such as [holdMain]'s hold, so it cannot show that a post queued.
     */
    private fun mainQueueIdle(): Boolean = Looper.getMainLooper().queue.isIdle

    @Test
    fun `syncOnForeground on the main thread registers at once, and the process's onStart reaches the provider`() {
        val called = CountDownLatch(1)
        val provider = Revokt.Provider { called.countDown().let { error("no instance in this row") } }
        val (counts, observer) =
            onMain {
                val before = registry.observerCount
                val observer = LifecycleHook.register(provider)
                (before to registry.observerCount) to observer
            }
        try {
            assertEquals("registered on the main thread at once", counts.first + 1, counts.second)
            onMain { registry.handleLifecycleEvent(Lifecycle.Event.ON_START) }
            assertTrue(called.await(30, TimeUnit.SECONDS))
        } finally {
            onMain {
                registry.handleLifecycleEvent(Lifecycle.Event.ON_STOP)
                registry.removeObserver(observer)
            }
        }
    }

    @Test
    fun `syncOnForeground off the main thread posts its registration to the main looper`() {
        val gate = CountDownLatch(1)
        // The main thread is held, so a posted registration cannot run before the queue below is read.
        val held = holdMain(gate)
        val failure = AtomicReference<Throwable?>()
        val registered = AtomicReference<RevoktLifecycleObserver?>()
        try {
            assertTrue("nothing queued on the held main looper yet", mainQueueIdle())
            // This test thread is not the main thread: addObserver here would throw.
            failure.set(runCatching { registered.set(LifecycleHook.register { error("unused") }) }.exceptionOrNull())
            assertNull("addObserver refuses a background thread; the call must not reach it there", failure.get())
            assertFalse("posted, so the held main looper has a task", mainQueueIdle())
        } finally {
            gate.countDown()
            held.join(30_000)
        }
        shadowOf(Looper.getMainLooper()).idle()
        val registeredNow = onMain { registry.observerCount }
        onMain { registered.get()?.let { registry.removeObserver(it) } }
        val afterRemoval = onMain { registry.observerCount }
        assertEquals("the posted registration ran on the main looper", afterRemoval + 1, registeredNow)
    }

    @Test
    fun `unregisterObserver on the main thread before a posted registration has run leaves no observer`() {
        val before = onMain { registry.observerCount }
        onMain {
            // Registered off the main thread, so posted behind this block.
            val observer = AtomicReference<Any?>()
            thread { observer.set(RevoktAndroid.registerObserver { error("unused") }) }.join()
            RevoktAndroid.unregisterObserver(checkNotNull(observer.get()))
        }
        assertEquals(before, onMain { registry.observerCount })
    }

    @Test
    fun `unregisterObserver off the main thread posts its removal behind the registration`() {
        val before = onMain { registry.observerCount }
        val gate = CountDownLatch(1)
        // The main thread is held, so both posts queue: a removal run before its registration would leave one behind.
        val held = holdMain(gate)
        try {
            assertTrue("nothing queued on the held main looper yet", mainQueueIdle())
            val observer = checkNotNull(RevoktAndroid.registerObserver { error("unused") })
            RevoktAndroid.unregisterObserver(observer)
            assertFalse("posted, so the held main looper has tasks", mainQueueIdle())
        } finally {
            gate.countDown()
            held.join(30_000)
        }
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("registered, then removed, in order", before, onMain { registry.observerCount })
    }

    /** Waits until [t] parks, as a `start()` waiting on another's `STARTING` does. */
    private fun awaitParked(t: Thread) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (t.state != Thread.State.WAITING && t.state != Thread.State.TIMED_WAITING) {
            check(t.isAlive) { "${t.name} returned without waiting" }
            check(System.nanoTime() < deadline) { "${t.name} did not wait" }
            Thread.onSpinWait()
        }
    }
}
