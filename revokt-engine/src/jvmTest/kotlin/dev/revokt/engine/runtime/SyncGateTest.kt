// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.JvmStorage
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.store.InMemoryStorage
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.DueGate
import dev.revokt.engine.update.PollSchedule
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import dev.revokt.engine.update.servedFile
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §5.1 "The due-time gate" and §6.5 `datasetLastSuccessAtMillis` on the data side (test-plan.md `SyncGateTest`):
 * which syncs write the success, the start task's skip and when the next sync is then due, the conditions that leave a
 * trigger due (no success, a success after now, an unreadable `updater.json`, a store read left unresolved, a store step
 * that served no `live` generation), and the gate read before the backoff. Over `JvmStorage` (a [Faulty] wrapper for the
 * fault rows), a fake clock (each call's `now`) and a fixed random source. The binding's rows (the explicit bypass,
 * joining, `syncIfDue()`) are revokt-jsse's `SyncGateTest`; the two-dataset rows run on [DueGate], since one dataset
 * is synced today.
 */
private const val MINUTE = 60_000L

@Timeout(60)
internal class SyncGateTest : SeedFixture() {
    private val seedRandom = 7
    private val interval = 6 * hour

    /** `POLL_INTERVAL − 1 h`: a success younger than this skips a trigger. */
    private val dueAfter = 5 * hour

    @TempDir
    lateinit var dir: Path

    private val disk: Faulty by lazy { Faulty(JvmStorage.directory(dir).backend) }
    private val diskStore: StoreLayout by lazy { StoreLayout(disk, Dataset.CRLITE, CrliteChannel.COMPAT) }

    /** A server one generation ahead of the seed, so the first start installs the seed and then the server's. */
    private val server = Server(ts = ts + 2 * hour)
    private val seedBytes by lazy { Seed().bytes() }

    /** The jitters each runtime draws, in order, from its own fixed random source. */
    private val jitters = Random(seedRandom).let { r -> List(2) { PollSchedule.jitterMillis(r) } }
    private val jitter = jitters[0]

    private fun runtime(
        seed: SeedSource? = Counted { seedBytes }.source,
        fetching: Boolean = true,
        storage: StorageBackend = disk,
        engine: TestEngine = TestEngine(),
    ): CrliteRuntime =
        CrliteRuntime(
            seed = seed,
            channel = CrliteChannel.COMPAT,
            crlite = true,
            fetchingSource = fetching,
            engine = engine,
            verifier = verifier,
            policy = RevoktPolicy.DEFAULT,
            pinnedRootSpkis = pinned,
            storage = storage,
            logger = logger,
            client = if (fetching) client(server.fetcher, source) else null,
            random = Random(seedRandom),
        )

    /** `start()`'s seed steps and the loader's start task at [now]. */
    private fun CrliteRuntime.start(now: Long): CrliteRuntime.StartTaskEnd =
        startTaskWithSync(startSeed(soleSeed = false, nowMillis = now)) { now }

    private fun CrliteRuntime.lastSync(now: Long): SyncResult? =
        state(RevoktLifecycle.STARTED, Enforcement.OBSERVE, emptyList(), null, now).lastSync

    private fun record(now: Long = ts): UpdaterRecord =
        assertNotNull((diskStore.updater(now) as? StoreRead.Found)?.value?.record, "updater.json reads")

    private fun requests(): Int = server.fetcher.requests.size

    private fun diskContents(): Map<String, List<Byte>> =
        disk.inner.names().associateWith { checkNotNull(disk.inner.read(it)).toList() }

    private fun SyncResult?.assert(
        outcome: SyncOutcome,
        stopReason: SyncStopReason? = null,
    ) = assertEquals(outcome to stopReason, this?.outcome to this?.stopReason, "$this")

    /**
     * A first start at [at] over an empty store: the seed installs, then the first sync installs the server's newer
     * generation and writes the success at [at].
     */
    private fun succeeded(at: Long = ts + 3 * hour): Long {
        val end = runtime().start(at)
        end.firstSync.assert(SyncOutcome.INSTALLED)
        assertEquals(at, record(at).datasetLastSuccessAtMillis)
        return at
    }

    /** A restart at [now] that the gate skips: no sync, nothing fetched or written, `pending` cleared. */
    private fun skippedRestart(
        s: Long,
        now: Long,
    ): CrliteRuntime {
        val before = diskContents()
        val fetched = requests()
        val runtime = runtime()
        val end = runtime.start(now)
        assertTrue(end.skipped, "the start task's gate skipped the first sync")
        assertNull(end.firstSync)
        assertNull(end.notRun)
        assertEquals(s + interval + jitter, end.nextAtMillis)
        assertEquals(fetched, requests(), "nothing fetched")
        assertEquals(before, diskContents(), "nothing written")
        assertFalse(assertNotNull(runtime.snapshot.snapshot.datasets[Dataset.CRLITE]).pending)
        assertNull(runtime.lastSync(now))
        return runtime
    }

    /** A restart at [now] whose first sync runs (one more fetch at least). */
    private fun syncedRestart(
        now: Long,
        runtime: CrliteRuntime = runtime(),
    ): SyncResult {
        val fetched = requests()
        val end = runtime.start(now)
        assertFalse(end.skipped)
        assertTrue(requests() > fetched, "the first sync fetched")
        return assertNotNull(end.firstSync)
    }

    @Test
    fun `INSTALLED, UNCHANGED and ROLLBACK_REFUSED write the success at the clock read in the attempt's write`() {
        val writes = AtomicInteger()
        disk.failWrite = { name ->
            if (name == updaterKey) writes.incrementAndGet()
            null
        }
        val runtime = runtime(seed = null)

        fun synced(
            at: Long,
            outcome: SyncOutcome,
            stopReason: SyncStopReason?,
            success: Long,
        ) {
            writes.set(0)
            val result = runtime.syncStep(at).result
            if (stopReason != null || outcome != SyncOutcome.FAILED) result.assert(outcome, stopReason)
            assertEquals(outcome, result.outcome)
            assertEquals(1, writes.get(), "one updater.json write")
            assertEquals(at, record(at).datasetLastAttemptAtMillis)
            assertEquals(success, record(at).datasetLastSuccessAtMillis)
        }
        val t0 = ts + 3 * hour
        synced(t0, SyncOutcome.INSTALLED, null, success = t0)
        synced(t0 + hour, SyncOutcome.UNCHANGED, null, success = t0 + hour)
        // The server moved back below the live generation.
        server.ts = ts + hour
        synced(t0 + 2 * hour, SyncOutcome.SKIPPED, SyncStopReason.ROLLBACK_REFUSED, success = t0 + 2 * hour)
        // SKIPPED with BACKOFF and FAILED leave it.
        server.overrides[monitor] = { response(503) }
        synced(t0 + 3 * hour, SyncOutcome.FAILED, null, success = t0 + 2 * hour)
        synced(t0 + 3 * hour + 60_000, SyncOutcome.SKIPPED, SyncStopReason.BACKOFF, success = t0 + 2 * hour)
    }

    @Test
    fun `with no fetching source a seed re-check writes the success beside the attempt, and gates the next one`() {
        var artifact = seedBytes
        val seed = Counted { artifact }
        val runtime = runtime(seed = seed.source, fetching = false)
        val t0 = ts + 3 * hour
        runtime.start(t0)
        assertNull(record(t0).datasetLastSuccessAtMillis, "a seed load at start() writes no success")
        val writes = AtomicInteger()
        disk.failWrite = { name ->
            if (name == updaterKey) writes.incrementAndGet()
            null
        }
        artifact = Seed(ts = ts + hour).bytes()
        for ((at, outcome) in listOf(t0 + hour to SyncOutcome.INSTALLED, t0 + 2 * hour to SyncOutcome.UNCHANGED)) {
            writes.set(0)
            runtime.syncStep(at).result.assert(outcome)
            assertEquals(1, writes.get(), "one updater.json write")
            assertEquals(at, record(at).datasetLastAttemptAtMillis)
            assertEquals(at, record(at).datasetLastSuccessAtMillis)
        }
        // A worker's or observer's re-check within the interval is skipped, the seed archive not opened.
        val s = t0 + 2 * hour
        val opens = seed.opens
        assertEquals(s + interval + jitter, runtime.skipUntilMillis(s + dueAfter - 1))
        assertEquals(opens, seed.opens)
        assertNull(runtime.skipUntilMillis(s + dueAfter))
    }

    @Test
    fun `a restart within POLL_INTERVAL minus 1 h of a success runs no first sync and syncs next after the interval`() {
        val s = succeeded()
        skippedRestart(s, s + dueAfter - 1)
    }

    @Test
    fun `a restart POLL_INTERVAL minus 1 h after the success runs the first sync`() {
        val s = succeeded()
        syncedRestart(s + dueAfter)
    }

    @Test
    fun `a restart at the success itself is skipped, and one before it, the clock set back, runs the first sync`() {
        val s = succeeded()
        skippedRestart(s, s)
        syncedRestart(s - 1)
    }

    @Test
    fun `an absent updater json leaves the first sync due`() {
        val s = succeeded()
        disk.inner.delete(updaterKey)
        syncedRestart(s + hour)
    }

    @Test
    fun `a malformed updater json leaves the first sync due`() {
        val s = succeeded()
        disk.inner.write(updaterKey, "{".encodeToByteArray())
        syncedRestart(s + hour)
    }

    @Test
    fun `an updater json that reads without a success leaves the first sync due`() {
        val s = succeeded()
        diskStore.writeUpdater(record(s).copy(datasetLastSuccessAtMillis = null), s)
        syncedRestart(s + hour)
    }

    @Test
    fun `an updater json read that throws at the gate leaves the trigger due`() {
        val s = succeeded()
        val now = s + hour
        val runtime = skippedRestart(s, now)
        // Thrown only now, after the store step, so only the gate's read throws.
        disk.failRead = { name -> if (name == updaterKey) IOException("unreadable") else null }
        assertNull(runtime.skipUntilMillis(now))
        disk.failRead = { null }
        assertEquals(s + interval + jitters[1], runtime.skipUntilMillis(now))
    }

    @Test
    fun `a restart within the interval with a corrupt live generation file runs the first sync`() {
        val s = succeeded()
        val live = assertNotNull((diskStore.pointer() as? StoreRead.Found)?.value?.live)
        disk.inner.write(diskStore.generationKey(live), "not a generation".encodeToByteArray())
        syncedRestart(s + hour)
    }

    @Test
    fun `a restart within the interval whose live fails and whose previous loads runs the first sync`() {
        val s = succeeded()
        val pointer = assertNotNull((diskStore.pointer() as? StoreRead.Found)?.value)
        assertNotNull(pointer.previous, "the seed's generation is the previous")
        val engine = refusingLive()
        val runtime = runtime(engine = engine)
        syncedRestart(s + hour, runtime)
        assertTrue(engine.prepared.size >= 2, "the live, then the previous: ${engine.prepared}")
    }

    @Test
    fun `after a fall back to the previous, the sync that heals the store closes the gate for the next trigger`() {
        val s = succeeded()
        val runtime = runtime(engine = refusingLive())
        val now = s + hour
        // Within the interval of s, but the store step served the previous: the first sync runs and heals the store.
        syncedRestart(now, runtime).assert(SyncOutcome.INSTALLED)
        assertEquals(now, record(now).datasetLastSuccessAtMillis)
        val live = assertNotNull((diskStore.pointer() as? StoreRead.Found)?.value?.live)
        assertEquals(live, runtime.snapshot.servedFile(Dataset.CRLITE), "the pointer's live is served again")
        // The next trigger within the interval of that sync is skipped; the gate drew no jitter before this one.
        assertEquals(now + interval + jitters[1], runtime.skipUntilMillis(now + hour))
    }

    @Test
    fun `after a fall back to the previous, a failed first sync leaves the next trigger due until a success`() {
        val s = succeeded()
        val runtime = runtime(engine = refusingLive())
        val now = s + hour
        server.overrides[monitor] = { response(503) }
        assertEquals(SyncOutcome.FAILED, syncedRestart(now, runtime).outcome)
        // The store still serves the previous: the retry 15 min later is due, though s is within the interval.
        assertNull(runtime.skipUntilMillis(now + 15 * MINUTE))
        server.overrides.clear()
        val at = now + 16 * MINUTE
        runtime.syncStep(at).result.assert(SyncOutcome.INSTALLED)
        // The INSTALLED sync drew the first jitter, so this skip draws the second.
        assertEquals(at + interval + jitters[1], runtime.skipUntilMillis(at + hour))
    }

    @Test
    fun `after a fall back to the previous, a failed sync at the time of the last success leaves the trigger due`() {
        val s = succeeded()
        // The clock reads the stored success again, as a clock set back can.
        val runtime = runtime(engine = refusingLive())
        server.overrides[monitor] = { response(503) }
        assertEquals(SyncOutcome.FAILED, syncedRestart(s, runtime).outcome)
        assertEquals(s, record(s).datasetLastSuccessAtMillis)
        assertNull(runtime.skipUntilMillis(s + 15 * MINUTE))
    }

    @Test
    fun `a restart within the interval after a newer seed installed with no sync since runs the first sync`() {
        val s = succeeded()
        val newer = Seed(ts = ts + 3 * hour).bytes()
        // An earlier process installed a newer seed and stopped before its first sync recorded an attempt.
        runtime(seed = Counted { newer }.source, fetching = false).start(s + hour)
        assertEquals(s + hour, record(s + hour).seedInstalledAtMillis)
        assertEquals(s, record(s + hour).datasetLastSuccessAtMillis)
        // This process serves that seed's generation as its live, with the STALE gate shut until an attempt.
        val runtime = runtime(seed = Counted { newer }.source)
        syncedRestart(s + 2 * hour, runtime)
        assertTrue(assertNotNull(runtime.snapshot.snapshot.datasets[Dataset.CRLITE]).staleGateOpen)
    }

    /** An engine that refuses its first `prepare`: the restart's live fails Load's step 4, and the previous loads. */
    private fun refusingLive(): TestEngine {
        var prepares = 0
        return TestEngine().apply {
            onPrepare = { check(prepares++ != 0) { "the engine refuses the live" } }
        }
    }

    @Test
    fun `a restart within the interval whose seed does not load and whose live file is corrupt runs the first sync`() {
        val s = succeeded()
        val live = assertNotNull((diskStore.pointer() as? StoreRead.Found)?.value?.live)
        disk.inner.write(diskStore.generationKey(live), "not a generation".encodeToByteArray())
        // The header reads; the records' signature does not verify, so the chain serves the previous.
        val bad = Seed().apply { signature = Seed(ts = ts + 1).signature() }.bytes()
        val engine = TestEngine()
        syncedRestart(s + hour, runtime(seed = Counted { bad }.source, engine = engine))
        assertTrue(engine.prepared.isNotEmpty(), "the previous was served")
    }

    @Test
    fun `a restart within the interval with no seed whose live fails runs the first sync`() {
        val s = succeeded()
        val engine = refusingLive()
        syncedRestart(s + hour, runtime(seed = null, engine = engine))
        assertTrue(engine.prepared.size >= 2, "the live, then the previous: ${engine.prepared}")
    }

    @Test
    fun `a restart within the interval with no seed whose live loads is skipped`() {
        val s = succeeded()
        val before = requests()
        val end = runtime(seed = null).start(s + hour)
        assertTrue(end.skipped)
        assertEquals(before, requests())
    }

    @Test
    fun `within the interval an unresolved store read is re-read at once and retried at its backoff, none skipped`() {
        val s = succeeded()
        disk.failRead = { name -> if (name == pointerKey) IOException("unreadable") else null }
        val runtime = runtime()
        var now = s + hour
        val end = runtime.start(now)
        assertTrue(runtime.storeReadUnresolved)
        assertFalse(end.skipped)
        end.firstSync.assert(SyncOutcome.FAILED, SyncStopReason.STORE_FAILED)
        var next = assertNotNull(end.nextAtMillis)
        for (wait in listOf(15, 30, 60, 120)) {
            assertEquals(now + wait * 60_000L, next)
            now = next
            assertNull(runtime.skipUntilMillis(now), "an unresolved read is never gated")
            val step = runtime.syncStep(now)
            step.result.assert(SyncOutcome.FAILED, SyncStopReason.STORE_FAILED)
            next = assertNotNull(step.nextAtMillis)
        }
    }

    @Test
    fun `on inMemory every start's first sync runs`() {
        val s = succeeded()
        assertTrue(syncedRestart(s + hour, runtime(storage = InMemoryStorage())).outcome != SyncOutcome.SKIPPED)
        assertTrue(syncedRestart(s + 2 * hour, runtime(storage = InMemoryStorage())).outcome != SyncOutcome.SKIPPED)
    }

    @Test
    fun `within the interval under a persisted backoff the gate skips before the backoff, writing nothing`() {
        val s = succeeded()
        val record = record(s)
        diskStore.writeUpdater(
            record.copy(sources = record.sources.mapValues { (_, it) -> it.copy(backoffUntilMillis = s + day) }),
            s,
        )
        skippedRestart(s, s + hour)
    }

    @Test
    fun `the gate's threshold is POLL_INTERVAL minus the 1 h flex, from 0, and a success after now is due`() {
        val now = ts + day
        assertEquals(dueAfter, DueGate.DUE_AFTER_MILLIS)
        assertTrue(DueGate.skips(now, now))
        assertTrue(DueGate.skips(now - dueAfter + 1, now))
        assertFalse(DueGate.skips(now - dueAfter, now))
        assertFalse(DueGate.skips(now + 1, now))
        assertFalse(DueGate.skips(null, now))
        assertFalse(DueGate.skips(Long.MIN_VALUE, Long.MAX_VALUE), "an age that overflows is due")
        assertFalse(DueGate.skips(Long.MAX_VALUE, Long.MIN_VALUE), "a success after now is due, the age wrapping")
    }

    @Test
    fun `with two datasets one success before the interval leaves the trigger due, and the next follows the earlier`() {
        val now = ts + day
        assertFalse(DueGate.skips(DueGate.earliest(listOf(now - hour, now - dueAfter)), now))
        assertFalse(DueGate.skips(DueGate.earliest(listOf(now - dueAfter, now - hour)), now))
        val earlier = now - 2 * hour
        val s = DueGate.earliest(listOf(now - hour, earlier))
        assertEquals(earlier, s)
        assertTrue(DueGate.skips(s, now))
        assertEquals(earlier + interval + jitter, DueGate.nextAtMillis(earlier, Random(seedRandom)))
        assertNull(DueGate.earliest(listOf(now - hour, null)), "a dataset with no success leaves it due")
        assertNull(DueGate.earliest(emptyList()))
    }
}
