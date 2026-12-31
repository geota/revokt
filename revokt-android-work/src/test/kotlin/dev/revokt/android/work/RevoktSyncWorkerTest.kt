// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android.work

import android.content.Context
import android.util.Log
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.BackoffPolicy
import androidx.work.Configuration
import androidx.work.Constraints
import androidx.work.Data
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ListenableWorker
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequest
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkRequest
import androidx.work.impl.WorkManagerImpl
import androidx.work.impl.model.WorkSpec
import androidx.work.impl.model.WorkSpecDao
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.KotlinRevocationEngine
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.android.AndroidStorage
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.LooperMode
import org.robolectric.shadows.ShadowLog
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlin.concurrent.thread
import kotlin.time.Clock
import kotlin.time.Instant
import org.junit.Rule as JUnitRule

/**
 * WorkManager's periodic sync (spec §3, revokt-android-work), the `RevoktSyncWorkerTest` row of test-plan.md "0.3
 * Android, OkHttp and Ktor rows" [Robolectric; `WorkManagerTestInitHelper`]. WorkManager runs on its test
 * initialisation with synchronous executors, so an `install` has enqueued when it returns. Most rows build the worker
 * with `TestListenableWorkerBuilder` and read its `Result` from `doWork()`; one row lets WorkManager create and run it
 * from the enqueued request. The instances sync from data/seed's test-signed fixture ([FixtureFeed]) at its recorded
 * clock reading.
 *
 * The main looper runs on its own thread (`INSTRUMENTATION_TEST`), as on a device, since the JUnit 4 `Timeout` rule runs
 * each test on a thread of its own (B61): the observer `install` registers off the main thread is posted there, and
 * [onMain] reads the registry behind it.
 */
@RunWith(RobolectricTestRunner::class)
@LooperMode(LooperMode.Mode.INSTRUMENTATION_TEST)
class RevoktSyncWorkerTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    private val hour = 3_600_000L
    private val context: Context = RuntimeEnvironment.getApplication()
    private val opened = ArrayList<Revokt>()
    private val installed = ArrayList<String>()
    private val clock = FakeClock(FixtureFeed.nowMillis)
    private val feed = FixtureFeed.Feed()

    private class FakeClock(
        @Volatile var millis: Long,
    ) : Clock {
        override fun now(): Instant = Instant.fromEpochMilliseconds(millis)
    }

    @Before
    fun setUp() {
        ShadowLog.clear()
        WorkManagerTestInitHelper.initializeTestWorkManager(
            context,
            Configuration.Builder().setExecutor(SynchronousExecutor()).build(),
        )
    }

    @After
    fun tearDown() {
        installed.forEach { RevoktWork.uninstall(context, it) }
        // The observers' removals are posted to the main looper: let them run before the next test reads the registry.
        onMain { }
        opened.forEach { it.close() }
    }

    /** A builder over the fixture's source and [feed], no seed, under `OBSERVE`, on [storage], at [clock]. */
    private fun builder(storage: RevoktStorage = RevoktStorage.inMemory()): Revokt.Builder =
        Revokt
            .builder()
            .channel(CrliteChannel.COMPAT)
            .seed(SeedSource.none())
            .remoteSettings(FixtureFeed.remoteSettings)
            .http(feed)
            .enforcement(Enforcement.OBSERVE)
            .storage(storage)
            .also { it.clock = clock }

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    private fun created(storage: RevoktStorage = RevoktStorage.inMemory()): Revokt = builder(storage).open()

    private fun install(
        name: String,
        provider: Revokt.Provider,
    ) {
        RevoktWork.install(context, provider, name)
        installed += name
    }

    /** A worker for [name] as WorkManager creates it, outside WorkManager: its `doWork()` result is the row's. */
    private fun worker(name: String?): RevoktSyncWorker =
        TestListenableWorkerBuilder
            .from(context, RevoktSyncWorker::class.java)
            .setInputData(Data.Builder().putString(RevoktWork.KEY_NAME, name).build())
            .build()

    private fun run(name: String): ListenableWorker.Result = worker(name).doWork()

    private fun workInfos(name: String): List<WorkInfo> =
        WorkManager.getInstance(context).getWorkInfosForUniqueWork("dev.revokt.sync.$name").get()

    private fun state(name: String): WorkInfo.State = workInfos(name).single().state

    private fun Revokt.lastOutcome(): SyncOutcome? = state.value.lastSync?.outcome

    /** The gated sync's end as a row's own call sees it, after the worker's. */
    private fun Revokt.gated(): SyncResult? = syncIfDue().get(30, TimeUnit.SECONDS)

    /** The worker's own `revokt` lines at [priority] (the instance's lines left out). */
    private fun lines(priority: Int): List<String> =
        ShadowLog
            .getLogsForTag("revokt")
            .filter { it.type == priority && it.msg.startsWith("sync worker:") }
            .map { it.msg }

    /** The stored `updater.json` of the `noBackup` store [name]. */
    private fun updaterJson(name: String): ByteArray =
        File(context.noBackupFilesDir, name).walk().first { it.name == "updater.json" }.readBytes()

    private val success = ListenableWorker.Result.success()
    private val retry = ListenableWorker.Result.retry()
    private val failure = ListenableWorker.Result.failure()

    @Test
    fun `a CREATED instance is started by the run, which joins the start task's first sync`() {
        val revokt = created()
        install("created", { revokt })
        assertEquals(success, run("created"))
        assertEquals(RevoktLifecycle.STARTED, revokt.state.value.lifecycle)
        assertEquals(SyncOutcome.INSTALLED, revokt.lastOutcome())
        assertEquals("the start task's first sync only", 1, feed.syncs.get())
    }

    @Test
    fun `INSTALLED, UNCHANGED and SKIPPED are a success, FAILED a retry`() {
        // Started here, with a first sync that failed, so that each run's sync is its own, never the start task's.
        val revokt = created()
        install("outcomes", { revokt })
        feed.fail = true
        revokt.start()
        assertEquals(SyncOutcome.FAILED, eventually { revokt.state.value.lastSync }.outcome)
        feed.fail = false
        clock.millis += 60_000
        assertEquals("under the failure backoff, nothing fetched", success, run("outcomes"))
        val skipped = revokt.state.value.lastSync
        assertEquals(SyncOutcome.SKIPPED to SyncStopReason.BACKOFF, skipped?.outcome to skipped?.stopReason)
        assertEquals(1, feed.syncs.get())
        clock.millis += 15 * 60_000
        assertEquals("past the backoff, with no success yet", success, run("outcomes"))
        assertEquals(SyncOutcome.INSTALLED, revokt.lastOutcome())
        clock.millis += 6 * hour
        assertEquals(success, run("outcomes"))
        assertEquals(SyncOutcome.UNCHANGED, revokt.lastOutcome())
        clock.millis += 6 * hour
        feed.fail = true
        assertEquals(retry, run("outcomes"))
        assertEquals(SyncOutcome.FAILED, revokt.lastOutcome())
        assertEquals(4, feed.syncs.get())
        assertEquals(emptyList<String>(), lines(Log.WARN) + lines(Log.ERROR))
    }

    @Test
    fun `a run within POLL_INTERVAL - 1 h of a success is skipped by the gate, a success fetching nothing`() {
        val revokt = created(AndroidStorage.noBackup(context, "gate"))
        install("gate", { revokt })
        assertEquals(success, run("gate"))
        val synced = revokt.state.value.lastSync
        assertEquals(SyncOutcome.INSTALLED, synced?.outcome)
        val written = updaterJson("gate")
        clock.millis += 5 * hour - 60_000
        assertEquals(success, run("gate"))
        assertEquals("nothing fetched", 1, feed.syncs.get())
        assertSame("lastSync unchanged", synced, revokt.state.value.lastSync)
        assertTrue("nothing written", written.contentEquals(updaterJson("gate")))
        assertNull("the gate is closed", revokt.gated())
        clock.millis += 2 * 60_000
        assertEquals(success, run("gate"))
        assertEquals("past the window the run syncs", 2, feed.syncs.get())
    }

    @Test
    fun `install enqueues one unique periodic work per name, 6 h with a 1 h flex, CONNECTED and exponential backoff`() {
        install("a", { error("unused") })
        install("b", { error("unused") })
        for (name in listOf("a", "b")) {
            val info = workInfos(name).single()
            assertEquals(WorkInfo.State.ENQUEUED, info.state)
            assertEquals(6 * hour, info.periodicityInfo?.repeatIntervalMillis)
            assertEquals(hour, info.periodicityInfo?.flexIntervalMillis)
            assertEquals(NetworkType.CONNECTED, info.constraints.requiredNetworkType)
            val spec = checkNotNull(workSpec(info.id.toString()))
            assertEquals(RevoktSyncWorker::class.java.name, spec.workerClassName)
            // The key is persisted with the request, so fixed from 0.3 (android.md): asserted as written, not by its constant.
            assertEquals(name, spec.input.getString("dev.revokt.sync.name"))
            assertEquals(BackoffPolicy.EXPONENTIAL, spec.backoffPolicy)
            assertEquals(WorkRequest.DEFAULT_BACKOFF_DELAY_MILLIS, spec.backoffDelayDuration)
        }
        assertTrue(workInfos("a").single().id != workInfos("b").single().id)
    }

    /**
     * The stored request WorkManager runs, which WorkInfo does not show in full (the backoff): read through WorkManager's
     * own DAO, reflectively, since its database type extends Room's, which is not on the test compile class path.
     */
    private fun workSpec(id: String): WorkSpec? {
        val database =
            WorkManagerImpl::class.java
                .getMethod(
                    "getWorkDatabase",
                ).invoke(WorkManagerImpl.getInstance(context))
        val dao = database.javaClass.getMethod("workSpecDao").invoke(database) as WorkSpecDao
        return dao.getWorkSpec(id)
    }

    @Test
    fun `install twice keeps one request, and its provider is the second`() {
        val first = created()
        val second = created()
        install("twice", { first })
        val id = workInfos("twice").single().id
        install("twice", { second })
        assertEquals("UPDATE keeps the one request", listOf(id), workInfos("twice").map { it.id })
        assertSame(second, RevoktWork.provider("twice")?.revokt())
    }

    @Test
    fun `WorkManager creates the worker by its class name from the enqueued request and the run syncs`() {
        val revokt = created()
        install("driven", { revokt })
        val id = workInfos("driven").single().id
        val driver = checkNotNull(WorkManagerTestInitHelper.getTestDriver(context))
        driver.setAllConstraintsMet(id)
        driver.setPeriodDelayMet(id)
        // WorkManager may hand the run to the main looper's thread: wait for its sync, then for the run to end.
        assertEquals(SyncOutcome.INSTALLED, eventually { revokt.state.value.lastSync }.outcome)
        val info = eventually { workInfos("driven").single().takeIf { it.state != WorkInfo.State.RUNNING } }
        assertEquals("a periodic success is enqueued for the next period", WorkInfo.State.ENQUEUED, info.state)
        assertEquals("no retry attempt", 0, info.runAttemptCount)
        assertEquals(emptyList<String>(), lines(Log.WARN) + lines(Log.ERROR))
    }

    @Test
    fun `a CLOSED instance fails the run and cancels the work, logged at ERROR`() {
        val closed = created().also { it.close() }
        install("closed", { closed })
        assertEquals(failure, run("closed"))
        assertEquals(WorkInfo.State.CANCELLED, state("closed"))
        assertEquals(1, lines(Log.ERROR).size)
        assertEquals(0, feed.syncs.get())
    }

    @Test
    fun `a run whose instance is closed leaves the work of an install made since, the same provider's included`() {
        val closed = created().also { it.close() }
        val fresh = created()
        var calls = 0
        val provider =
            object : Revokt.Provider {
                override fun revokt(): Revokt {
                    if (calls++ > 0) return fresh
                    // The app replaces the closed instance while the run holds it.
                    install("replaced", this)
                    return closed
                }
            }
        install("replaced", provider)
        assertEquals("the next run takes the new install's instance", retry, run("replaced"))
        assertEquals(WorkInfo.State.ENQUEUED, state("replaced"))
        assertEquals(0, lines(Log.ERROR).size)
        assertEquals(1, lines(Log.WARN).size)
        assertEquals(success, run("replaced"))
    }

    @Test
    fun `a run with no registered provider fails and cancels its own unique work, logged at ERROR`() {
        // Work a previous process enqueued, whose provider this process never installed. CONNECTED, as install's, keeps
        // WorkManager's test scheduler from running it at once.
        val request =
            PeriodicWorkRequest
                .Builder(RevoktSyncWorker::class.java, 6, TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .setInputData(Data.Builder().putString(RevoktWork.KEY_NAME, "orphan").build())
                .build()
        WorkManager
            .getInstance(context)
            .enqueueUniquePeriodicWork("dev.revokt.sync.orphan", ExistingPeriodicWorkPolicy.UPDATE, request)
            .result
            .get()
        val other = created()
        install("other", { other })
        assertEquals(failure, run("orphan"))
        assertEquals(WorkInfo.State.CANCELLED, state("orphan"))
        assertEquals("only its own work", WorkInfo.State.ENQUEUED, state("other"))
        assertEquals(lines(Log.ERROR).toString(), 1, lines(Log.ERROR).size)
        assertTrue(lines(Log.ERROR)[0], lines(Log.ERROR)[0].contains("RevoktWork.install"))
    }

    @Test
    fun `the missing-provider cancel re-reads the registry under install's lock, so a racing install's work stays`() {
        // An install that lands before a run's check: the check finds its provider and cancels nothing. One that lands
        // after it enqueues behind the cancel. With none registered the check cancels: the orphan row.
        val revokt = created()
        install("late", { revokt })
        assertNotNull(RevoktWork.cancelIfUninstalled(context, "late"))
        assertEquals(WorkInfo.State.ENQUEUED, state("late"))
    }

    @Test
    fun `a provider that throws is a retry, logged at WARN`() {
        install("throwing", { throw IllegalStateException("no instance yet") })
        assertEquals(retry, run("throwing"))
        assertEquals(1, lines(Log.WARN).size)
        assertEquals(WorkInfo.State.ENQUEUED, state("throwing"))
    }

    @Test
    fun `a start that throws is a retry, logged at WARN, and the work stays`() {
        val first = created(AndroidStorage.noBackup(context, "taken"))
        first.start()
        // A second instance on one store throws from start() (spec §5.1), and stays CREATED.
        val second = created(AndroidStorage.noBackup(context, "taken"))
        install("taken", { second })
        assertEquals(retry, run("taken"))
        assertEquals(RevoktLifecycle.CREATED, second.state.value.lifecycle)
        assertEquals(1, lines(Log.WARN).size)
        assertTrue(lines(Log.WARN)[0], lines(Log.WARN)[0].contains("start()"))
        assertEquals(WorkInfo.State.ENQUEUED, state("taken"))
    }

    @Test
    fun `a start that throws SEED_CHANNEL_MISMATCH fails the run and cancels the work, logged at ERROR`() {
        // The fixture's seed is for COMPAT: an instance configured for DEFAULT throws at start() (spec §4).
        val mismatched =
            builder()
                .channel(CrliteChannel.DEFAULT)
                .seed(SeedSource.of { ByteArrayInputStream(FixtureFeed.seed) })
                .open()
        install("mismatch", { mismatched })
        assertEquals(failure, run("mismatch"))
        assertEquals(RevoktLifecycle.CREATED, mismatched.state.value.lifecycle)
        assertEquals(WorkInfo.State.CANCELLED, state("mismatch"))
        assertEquals(1, lines(Log.ERROR).size)
        assertEquals(emptyList<String>(), lines(Log.WARN))
    }

    @Test
    fun `a start that throws for a validate ERROR fails the run and cancels the work, logged at ERROR`() {
        // STRICT rejects NO_DATA and the instance has no seed: NO_DATA_REJECTS_WITHOUT_LOCAL_DATA, an ERROR under ENFORCE.
        val invalid =
            builder()
                .policy(RevoktPolicy.STRICT)
                .enforcement(Enforcement.ENFORCE)
                .open()
        install("invalid", { invalid })
        assertEquals(failure, run("invalid"))
        assertEquals(RevoktLifecycle.CREATED, invalid.state.value.lifecycle)
        assertEquals(WorkInfo.State.CANCELLED, state("invalid"))
        assertEquals(1, lines(Log.ERROR).size)
        assertEquals(0, feed.syncs.get())
    }

    /** The fixture's seed with `seed.json` naming [channel]: the header [FixtureFeed.seed] has, another channel's. */
    private fun seedFor(channel: String): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            ZipInputStream(ByteArrayInputStream(FixtureFeed.seed)).use { input ->
                generateSequence { input.nextEntry }.forEach { entry ->
                    val bytes = input.readBytes()
                    zip.putNextEntry(ZipEntry(entry.name))
                    zip.write(if (entry.name == "seed.json") retargeted(bytes, channel) else bytes)
                    zip.closeEntry()
                }
            }
        }
        return out.toByteArray()
    }

    /** `seed.json`'s [bytes] with its `channel` changed from `COMPAT` to [channel]. */
    private fun retargeted(
        bytes: ByteArray,
        channel: String,
    ): ByteArray {
        val header = String(bytes, Charsets.UTF_8)
        val compat = "\"channel\":\"COMPAT\""
        check(compat in header) { header }
        return header.replace(compat, "\"channel\":\"$channel\"").toByteArray(Charsets.UTF_8)
    }

    /**
     * A seed source whose sole-seed decode (`CrliteRuntime.decodeSeed`, on `start()`'s thread with the factory lock
     * released, the `STARTING` window of spec §5.1) is held until [gate] opens and then reads [decoded]; the header check
     * before it, under the lock, reads the fixture's own seed. [decoders] names each thread that reached the decode.
     */
    private class HeldDecode(
        private val decoded: ByteArray,
    ) {
        val decoding = CountDownLatch(1)
        val gate = CountDownLatch(1)
        val decoders: MutableSet<String> = ConcurrentHashMap.newKeySet()
        val source: SeedSource =
            SeedSource.of {
                if (Thread.currentThread().stackTrace.any { it.methodName == "decodeSeed" }) {
                    decoders += Thread.currentThread().name
                    decoding.countDown()
                    gate.await(30, TimeUnit.SECONDS)
                    ByteArrayInputStream(decoded)
                } else {
                    ByteArrayInputStream(FixtureFeed.seed)
                }
            }
    }

    @Test
    fun `a start waiting on the app's whose decode meets a replaced seed is a retry, and the work stays`() {
        val held = HeldDecode(seedFor("DEFAULT"))
        // The sole-seed ENFORCE configuration (spec §4 S bullet): start() decodes the seed with the lock released.
        val revokt =
            builder()
                .seed(held.source)
                .enforcement(Enforcement.ENFORCE)
                .open()
        install("waiting", { revokt })
        val appFailure = AtomicReference<Throwable?>()
        val app = thread(name = "app-start") { appFailure.set(runCatching { revokt.start() }.exceptionOrNull()) }
        assertTrue(held.decoding.await(30, TimeUnit.SECONDS))
        val result = AtomicReference<ListenableWorker.Result>()
        val running = thread(name = "worker") { result.set(run("waiting")) }
        try {
            awaitParked(running)
        } finally {
            held.gate.countDown()
        }
        app.join(30_000)
        running.join(30_000)
        assertFalse(app.isAlive || running.isAlive)
        // The decode continues from the archive whose header passed (#567), so another channel's seed opened in its
        // place is a different archive: SEED_UNREADABLE, never a load of it, and a later run may start (a retry).
        assertTrue("${appFailure.get()}", appFailure.get()?.message?.startsWith("SEED_UNREADABLE:") == true)
        assertEquals("the worker's start() waited on the app's and decoded nothing", setOf("app-start"), held.decoders)
        assertEquals("its throw carries the app's as its cause", retry, result.get())
        assertEquals(RevoktLifecycle.CREATED, revokt.state.value.lifecycle)
        assertEquals(WorkInfo.State.ENQUEUED, state("waiting"))
        assertEquals(1, lines(Log.WARN).size)
        assertEquals(emptyList<String>(), lines(Log.ERROR))
    }

    @Test
    fun `a close while the run waits on its sync fails the run and cancels the work`() {
        val hold = CountDownLatch(1)
        val revokt = heldNextSync("closing", hold)
        val result = AtomicReference<ListenableWorker.Result>()
        val running = thread(name = "worker") { result.set(run("closing")) }
        var closer: Thread? = null
        try {
            assertTrue(feed.entered.await(30, TimeUnit.SECONDS))
            // close() fails the pending syncIfDue() future with IllegalStateException("closed") (spec §4).
            closer = thread(name = "closer") { revokt.close() }
            running.join(30_000)
            assertFalse(running.isAlive)
        } finally {
            hold.countDown()
            closer?.join(30_000)
        }
        assertEquals(failure, result.get())
        assertEquals(WorkInfo.State.CANCELLED, state("closing"))
        assertEquals(1, lines(Log.ERROR).size)
    }

    /** The Kotlin engine, whose `close()`, `Revokt.close()`'s last step, waits for [release]. */
    private class CloseHeld(
        private val inner: RevocationEngine = KotlinRevocationEngine(),
    ) : RevocationEngine by inner {
        val closing = CountDownLatch(1)
        val release = CountDownLatch(1)

        override fun close() {
            closing.countDown()
            release.await(30, TimeUnit.SECONDS)
            inner.close()
        }
    }

    @Test
    fun `a run on an instance whose close is under way, before CLOSED is published, fails and cancels the work`() {
        val engine = CloseHeld()
        val revokt = builder().revocationEngine(engine).open()
        install("closing-engine", { revokt })
        revokt.start()
        eventually { revokt.state.value.lastSync }
        val closer = thread(name = "closer") { revokt.close() }
        try {
            assertTrue(engine.closing.await(30, TimeUnit.SECONDS))
            assertEquals(
                "close() publishes CLOSED on state last, so the run passes its state checks",
                RevoktLifecycle.STARTED,
                revokt.state.value.lifecycle,
            )
            assertEquals(failure, run("closing-engine"))
        } finally {
            engine.release.countDown()
            closer.join(30_000)
        }
        assertEquals(WorkInfo.State.CANCELLED, state("closing-engine"))
        assertEquals(1, lines(Log.ERROR).size)
    }

    @Test
    fun `a close during the run's own start fails the run at syncIfDue and cancels the work`() {
        // The run starts the instance and waits on the start task's first sync, which the feed holds; a close() then
        // makes that start() return normally (spec §5.1), and its syncIfDue() throws, close() still in engine.close().
        val engine = CloseHeld()
        val revokt = builder().revocationEngine(engine).open()
        install("closing-start", { revokt })
        val hold = CountDownLatch(1)
        feed.hold = hold
        val result = AtomicReference<ListenableWorker.Result>()
        val running = thread(name = "worker") { result.set(run("closing-start")) }
        var closer: Thread? = null
        try {
            assertTrue(feed.entered.await(30, TimeUnit.SECONDS))
            closer = thread(name = "closer") { revokt.close() }
            assertTrue(engine.closing.await(30, TimeUnit.SECONDS))
            running.join(30_000)
            assertFalse(running.isAlive)
        } finally {
            hold.countDown()
            engine.release.countDown()
            closer?.join(30_000)
        }
        assertEquals(failure, result.get())
        assertEquals(WorkInfo.State.CANCELLED, state("closing-start"))
        assertEquals(lines(Log.ERROR).toString(), 1, lines(Log.ERROR).size)
        assertEquals(lines(Log.WARN).toString(), 0, lines(Log.WARN).size)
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

    @Test
    fun `uninstall cancels the work and removes the provider`() {
        val revokt = created()
        RevoktWork.install(context, { revokt }, "gone")
        assertNotNull(RevoktWork.provider("gone"))
        RevoktWork.uninstall(context, "gone")
        assertEquals(WorkInfo.State.CANCELLED, state("gone"))
        assertNull(RevoktWork.provider("gone"))
        assertEquals("a run after it finds no provider", failure, run("gone"))
    }

    @Test
    fun `the default name's unique work is dev_revokt_sync_default, which WorkManager cancels by name alone`() {
        RevoktWork.install(context, { error("unused") })
        installed += "default"
        // The name an app that has removed revokt-android-work cancels by (android.md, the README): written out, never
        // through RevoktWork's constants, since WorkManager persists it, so it is fixed from 0.3.
        val name = "dev.revokt.sync.default"
        val workManager = WorkManager.getInstance(context)
        val info = workManager.getWorkInfosForUniqueWork(name).get().single()
        assertEquals(WorkInfo.State.ENQUEUED, info.state)
        assertEquals(RevoktSyncWorker::class.java.name, checkNotNull(workSpec(info.id.toString())).workerClassName)
        workManager.cancelUniqueWork(name).result.get()
        val cancelled = workManager.getWorkInfosForUniqueWork(name).get().single()
        assertEquals(WorkInfo.State.CANCELLED, cancelled.state)
    }

    private val registry: LifecycleRegistry get() = ProcessLifecycleOwner.get().lifecycle as LifecycleRegistry

    @Test
    fun `install registers one lifecycle observer per name and uninstall removes it`() {
        val before = onMain { registry.observerCount }
        RevoktWork.install(context, { error("unused") }, "observed")
        assertEquals("install registers the §5.2 observer", before + 1, onMain { registry.observerCount })
        RevoktWork.install(context, { error("unused") }, "observed")
        assertEquals("a second install replaces it", before + 1, onMain { registry.observerCount })
        RevoktWork.uninstall(context, "observed")
        assertEquals("uninstall removes the observer install registered", before, onMain { registry.observerCount })
    }

    @Test
    fun `on an instance running on the in-memory fallback the worker's sync installs in memory`() {
        // A group-writable store directory fails STRICT ownership: STORE_UNREADABLE, and the instance runs in memory.
        val root = File(context.noBackupFilesDir, "shared")
        assertTrue(root.mkdirs())
        Files.setPosixFilePermissions(root.toPath(), PosixFilePermissions.fromString("rwxrwx---"))
        val revokt = created(AndroidStorage.noBackup(context, "shared"))
        install("fallback", { revokt })
        // The start task's first sync fails, so the install is the run's own sync.
        feed.fail = true
        revokt.start()
        assertEquals(SyncOutcome.FAILED, eventually { revokt.state.value.lastSync }.outcome)
        assertTrue(revokt.state.value.storageFallback)
        feed.fail = false
        clock.millis += 16 * 60_000
        assertEquals(success, run("fallback"))
        assertEquals(SyncOutcome.INSTALLED, revokt.lastOutcome())
        assertEquals(2, feed.syncs.get())
        assertEquals("nothing written to the store", listOf<String>(), root.list()!!.toList())
    }

    /**
     * A started instance whose first sync has ended, installed under [name], with the clock past the gate and [feed]
     * holding the next sync's first request until [hold] is counted down.
     */
    private fun heldNextSync(
        name: String,
        hold: CountDownLatch,
    ): Revokt {
        val revokt = created()
        install(name, { revokt })
        revokt.start()
        assertEquals(SyncOutcome.INSTALLED, eventually { revokt.state.value.lastSync }.outcome)
        clock.millis += 6 * hour
        feed.entered = CountDownLatch(1)
        feed.hold = hold
        return revokt
    }

    @Test
    fun `on onStopped the worker returns, and the sync completes on the loader`() {
        val hold = CountDownLatch(1)
        val revokt = heldNextSync("stopped", hold)
        val synced = revokt.state.value.lastSync
        val worker = worker("stopped")
        val result = AtomicReference<ListenableWorker.Result>()
        val running = thread(name = "worker") { result.set(worker.doWork()) }
        try {
            assertTrue(feed.entered.await(30, TimeUnit.SECONDS))
            worker.onStopped()
            running.join(30_000)
            assertFalse("the worker returned while the sync is held", running.isAlive)
            assertNotNull(result.get())
            assertSame("the sync has not ended", synced, revokt.state.value.lastSync)
        } finally {
            hold.countDown()
        }
        assertEquals("the stopped run's sync, joined", SyncOutcome.UNCHANGED, revokt.gated()?.outcome)
        assertEquals(2, feed.syncs.get())
    }

    @Test
    fun `an interrupted worker returns with its interrupt kept, and the sync completes on the loader`() {
        val hold = CountDownLatch(1)
        val revokt = heldNextSync("interrupted", hold)
        val interrupted = AtomicReference<Boolean>()
        val result = AtomicReference<ListenableWorker.Result>()
        val running =
            thread(name = "worker") {
                result.set(run("interrupted"))
                interrupted.set(Thread.currentThread().isInterrupted)
            }
        try {
            assertTrue(feed.entered.await(30, TimeUnit.SECONDS))
            running.interrupt()
            running.join(30_000)
            assertFalse(running.isAlive)
            assertEquals(true, interrupted.get())
            assertNotNull(result.get())
        } finally {
            hold.countDown()
        }
        assertEquals("the interrupted run's sync, joined", SyncOutcome.UNCHANGED, revokt.gated()?.outcome)
        assertEquals(2, feed.syncs.get())
    }

    /** [read]'s first non-null value, polled for up to 30 s. */
    private fun <T : Any> eventually(read: () -> T?): T {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (true) {
            read()?.let { return it }
            check(System.nanoTime() < deadline) { "never happened" }
            Thread.sleep(5)
        }
    }

    /** Runs [block] on the main thread, behind any task posted to it before, and returns its value. */
    private fun <T> onMain(block: () -> T): T {
        val result = AtomicReference<T>()
        InstrumentationRegistry.getInstrumentation().runOnMainSync { result.set(block()) }
        return result.get()
    }
}
