// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class, dev.revokt.RevoktTestingApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Finding
import dev.revokt.RevocationEngine
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.engine.fetch.client
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.StoreVersion
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.Honest
import org.junit.jupiter.api.Timeout
import java.io.IOException
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * `resetState()`'s data side (spec §4 `resetState`, §6.5, §10's watermark residual, §5.1's due-time gate):
 * [CrliteRuntime.reset] deletes every key but `store.version`, re-runs the start task's store step as a fresh loader
 * would while the published and engine generations stay live, then swaps with `generationEpoch++`, or, when no local
 * source yields a generation, publishes the empty snapshot and only then clears the engine. The loader task, the call
 * forms, `close()` and the first sync are `ResetStateTest`'s (revokt-jsse).
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
internal class CrliteRuntimeResetTest : SeedFixture() {
    private val minute = 60_000L
    private val synced = ts + 2 * hour
    private val now = ts + 3 * hour
    private val seedId = "$ts/${delta.id}"
    private val syncedId = "$synced/${delta.id}"
    private val opened = ArrayList<CrliteRuntime>()

    @AfterTest
    fun closeStores() {
        opened.forEach { it.closeStore() }
    }

    /** An engine over [inner] that records what the published snapshot held at each `clear()`. */
    private class Clearing(
        val inner: TestEngine = TestEngine(),
    ) : RevocationEngine by inner {
        lateinit var runtime: CrliteRuntime
        val clears = ArrayList<DatasetGeneration?>()

        override fun clear() {
            clears += runtime.snapshot.snapshot.datasets[Dataset.CRLITE]
            inner.clear()
        }
    }

    private fun runtime(
        seed: SeedSource?,
        engine: Clearing = Clearing(),
        server: Server = Server(ts = synced),
    ): CrliteRuntime =
        CrliteRuntime(
            seed = seed,
            channel = CrliteChannel.COMPAT,
            crlite = true,
            fetchingSource = true,
            engine = engine,
            verifier = verifier,
            policy = RevoktPolicy.DEFAULT,
            pinnedRootSpkis = pinned,
            storage = storage,
            logger = logger,
            client = client(server.fetcher, source),
            random = Random(7),
        ).also {
            engine.runtime = it
            it.openStore()
            opened += it
        }

    /** [runtime] started: the seed when [seed] is set, then the first sync's generation at [synced]. */
    private fun started(
        seed: SeedSource?,
        engine: Clearing = Clearing(),
    ): CrliteRuntime =
        runtime(seed, engine).also {
            it.startTask(it.startSeed(soleSeed = false, nowMillis = now)) { now }
            assertEquals(syncedId, it.crlite().generationId, "the first sync installed")
        }

    private fun CrliteRuntime.crlite(): DatasetGeneration = assertNotNull(snapshot.snapshot.datasets[Dataset.CRLITE])

    private fun CrliteRuntime.epoch(): Long = snapshot.snapshot.generationEpoch

    private fun CrliteRuntime.storeFailures(): Long = counters.status(trustManagerCount = 0).storeFailures

    private fun seedSource(): Counted = Seed().bytes().let { bytes -> Counted { bytes } }

    /** An evaluation of an honest chain through [runtime]'s evaluator: its CRLITE data state. */
    private fun evaluate(runtime: CrliteRuntime): Finding.DataState {
        val h = Honest()
        val indexed = EvaluatorRig.indexed(listOf(h.root.der), WalkerHarness.SNAPSHOT_ID)
        val evaluator = runtime.evaluator({ RevoktLifecycle.STARTED }, { indexed }, null) { now }
        val verdict = evaluator.evaluate(EvaluationRequest.Builder().verifiedPath(h.path.map(FixtureCert::der)).build())
        return assertNotNull(verdict.dataStates[Dataset.CRLITE])
    }

    @Test
    fun `a reset over a synced generation reinstalls the seed, keeps store version and swaps once with epoch++`() {
        val seed = seedSource()
        val engine = Clearing()
        val runtime = started(seed.source, engine)
        storage.inner.write("crlite/default/updater.json", "{}".encodeToByteArray())
        val before = runtime.epoch()
        val failures = runtime.storeFailures()
        val end = runtime.reset { now + minute }
        assertNull(end.failure)
        assertNull(end.fatal)
        // The seed, not the synced generation the seed-load rule would keep beside a served one.
        assertEquals(seedId, runtime.crlite().generationId)
        assertTrue(runtime.crlite().fromSeed)
        assertFalse(runtime.crlite().pending)
        assertEquals(before + 1, runtime.epoch(), "one swap, generationEpoch++")
        assertEquals(seedId, engine.inner.live)
        assertEquals(emptyList<DatasetGeneration?>(), engine.clears, "a seeded reset never clears the engine")
        // Every key but store.version went, the other channel's included; what is left is the seed's install.
        assertEquals(StoreVersion.encode(StoreVersion.CURRENT).toList(), storage.inner.read(StoreVersion.KEY)?.toList())
        assertNull(storage.inner.read("crlite/default/updater.json"))
        val name = assertNotNull(runtime.crlite().generationFile)
        assertEquals(listOf(name), store.generationNames().toList())
        assertEquals(Pointer(name, null), assertIs<StoreRead.Found<Pointer>>(store.pointer()).value)
        // The watermark restarts from the seed's <ts> (§10), and the deleted served file counts nothing.
        val record = updater(now + minute)
        assertEquals(ts, record.watermarkMillis)
        // updater.json was deleted, not carried over: no cursor, no source entry and no success survive.
        assertEquals(emptyMap(), record.sources)
        assertNull(record.datasetLastSuccessAtMillis)
        assertEquals(failures, runtime.storeFailures())
        assertFalse(runtime.storeReadUnresolved)
    }

    @Test
    fun `during the reset the old generation stays published and served, and no evaluation is NO_DATA`() {
        val seed = seedSource()
        val engine = Clearing()
        val runtime = started(seed.source, engine)
        val before = runtime.epoch()
        val seen = ArrayList<Pair<String?, Long>>()
        val states = ArrayList<Finding.DataState>()
        engine.inner.onPrepare = {
            seen += runtime.crlite().generationId to runtime.epoch()
            assertEquals(syncedId, engine.inner.live, "the engine still serves the old generation")
            states += evaluate(runtime)
        }
        engine.inner.onActivate = {
            seen += runtime.crlite().generationId to runtime.epoch()
            states += evaluate(runtime)
        }
        runtime.reset { now + minute }
        states += evaluate(runtime)
        assertEquals(listOf<Pair<String?, Long>>(syncedId to before, syncedId to before), seen)
        assertEquals(listOf(syncedId, syncedId, seedId), states.map { it.generationId })
        assertTrue(states.none { Rule.NO_DATA in it.rules }, "${states.map { it.rules }}")
    }

    @Test
    fun `with no seed the reset publishes the empty snapshot, then clears the engine`() {
        val engine = Clearing()
        val runtime = started(null, engine)
        val before = runtime.epoch()
        runtime.reset { now + minute }
        val cleared = runtime.crlite()
        assertNull(cleared.generationId)
        assertFalse(cleared.pending)
        assertEquals(before + 1, runtime.epoch())
        // The empty snapshot was published first: the one clear() saw it.
        assertEquals(listOf<String?>(null), engine.clears.map { it?.generationId })
        assertNull(engine.inner.live)
        assertEquals(setOf(StoreVersion.KEY), storage.inner.names())
        assertTrue(Rule.NO_DATA in evaluate(runtime).rules)
    }

    @Test
    fun `a seed that no longer opens yields no generation - the empty snapshot, then the engine cleared`() {
        var bytes: ByteArray? = Seed().bytes()
        val engine = Clearing()
        val runtime = started(SeedSource.of { bytes?.inputStream() }, engine)
        bytes = null
        runtime.reset { now + minute }
        assertNull(runtime.crlite().generationId)
        assertEquals(1, engine.clears.size)
        assertNull(engine.clears.single()?.generationId)
        assertFalse(runtime.storeReadUnresolved)
    }

    @Test
    fun `a delete that throws stops the reset - nothing re-run, the live generation kept, one store failure`() {
        val seed = seedSource()
        val engine = Clearing()
        val runtime = started(seed.source, engine)
        val before = runtime.epoch()
        val opens = seed.opens
        val failures = runtime.storeFailures()
        storage.failDelete = { name -> if ("/blobs/" in name) IOException("the disk refused") else null }
        val end = runtime.reset { now + minute }
        assertIs<IOException>(assertIs<IllegalStateException>(end.failure).cause)
        assertNull(end.fatal)
        assertEquals(syncedId, runtime.crlite().generationId)
        assertEquals(before, runtime.epoch())
        assertEquals(syncedId, engine.inner.live)
        assertEquals(emptyList<DatasetGeneration?>(), engine.clears)
        assertEquals(opens, seed.opens, "the seed is not re-run")
        assertEquals(failures + 1, runtime.storeFailures())
        assertTrue(store.generationNames().isEmpty(), "generation files go before blobs")
        assertIs<StoreRead.Absent>(store.pointer())
        // updater.json, deleted last, is still there with the success, yet the first sync is due: it heals the store.
        assertNotNull(updater(now + minute).datasetLastSuccessAtMillis)
        assertNull(runtime.skipUntilMillis(now + 2 * minute))
    }

    @Test
    fun `a delete that throws at a generation file leaves the pointer already deleted`() {
        val runtime = started(seedSource().source)
        storage.failDelete = { name -> if ("/generations/" in name) IOException("the disk refused") else null }
        assertNotNull(runtime.reset { now + minute }.failure)
        assertIs<StoreRead.Absent>(store.pointer(), "the pointer goes before any generation file")
        assertTrue(store.generationNames().isNotEmpty())
        assertEquals(syncedId, runtime.crlite().generationId)
    }

    /** [runtime]'s published generation, epoch and engine as before a reset that must keep them, after it. */
    private fun assertKept(
        runtime: CrliteRuntime,
        engine: Clearing,
        epoch: Long,
    ) {
        assertEquals(syncedId, runtime.crlite().generationId)
        assertEquals(epoch, runtime.epoch())
        assertEquals(syncedId, engine.inner.live)
        assertEquals(emptyList<DatasetGeneration?>(), engine.clears)
        assertTrue(Rule.NO_DATA !in evaluate(runtime).rules)
        assertFalse(runtime.storeReadUnresolved, "the live generation is loaded: a sync applies the floor beside it")
        assertNull(runtime.skipUntilMillis(now + 2 * minute), "the first sync is due, to heal the store")
    }

    @Test
    fun `a re-run whose seed write throws swaps nothing - the live generation kept, the call failed with the cause`() {
        val engine = Clearing()
        val runtime = started(seedSource().source, engine)
        val before = runtime.epoch()
        storage.failWrite = { name -> if ("/blobs/" in name) IOException("disk full") else null }
        val end = runtime.reset { now + minute }
        assertIs<IOException>(assertIs<IllegalStateException>(end.failure).cause)
        assertNull(end.fatal)
        assertKept(runtime, engine, before)
    }

    @Test
    fun `a re-run that close() interrupts swaps nothing - the engine is never cleared under in-flight handshakes`() {
        val bytes = Seed().bytes()
        var interrupt = false
        val engine = Clearing()
        // close()'s interrupt lands during the re-run's seed step, which then opens no archive.
        val seed =
            SeedSource.of {
                if (interrupt) Thread.currentThread().interrupt()
                bytes.inputStream().takeUnless { interrupt }
            }
        val runtime = started(seed, engine)
        val before = runtime.epoch()
        interrupt = true
        val end =
            try {
                runtime.reset { now + minute }
            } finally {
                assertTrue(Thread.interrupted(), "the interrupt is kept for the loader's stop")
            }
        assertIs<IllegalStateException>(end.failure)
        assertNull(end.fatal)
        assertKept(runtime, engine, before)
    }

    @Test
    fun `a fatal error in the re-run fails the call with it and swaps nothing`() {
        var bytes: ByteArray? = Seed().bytes()
        val engine = Clearing()
        val runtime = started(SeedSource.of { bytes?.inputStream() }, engine)
        val before = runtime.epoch()
        // With no seed to open, the re-run's chain reads the pointer, which throws a fatal error.
        bytes = null
        val oom = OutOfMemoryError("test")
        storage.failRead = { name -> if (name == pointerKey) oom else null }
        val end = runtime.reset { now + minute }
        storage.failRead = { null }
        assertSame(oom, end.failure)
        assertSame(oom, end.fatal)
        assertKept(runtime, engine, before)
    }

    @Test
    fun `a reset that resolves resolves a store read the start task left unresolved`() {
        val runtime = runtime(seedSource().source)
        storage.failRead = { name -> if (name == pointerKey) IOException("the first read") else null }
        runtime.startTask(runtime.startSeed(soleSeed = false, nowMillis = now)) { now }
        assertTrue(runtime.storeReadUnresolved)
        storage.failRead = { null }
        assertNull(runtime.reset { now + minute }.failure)
        assertEquals(seedId, runtime.crlite().generationId)
        assertFalse(runtime.storeReadUnresolved)
    }

    @Test
    fun `after a reset the due-time gate finds the next trigger due, although a success was just recorded`() {
        val runtime = started(seedSource().source)
        assertNotNull(runtime.skipUntilMillis(now + minute), "a success a minute ago skips an automatic trigger")
        runtime.reset { now + minute }
        assertNull(runtime.skipUntilMillis(now + 2 * minute), "the success was deleted with updater.json")
    }
}
