// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.seed

import dev.revokt.Dataset
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.VerifyResult
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.runtime.CrliteRuntime.SeedStep
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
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

/**
 * The first fatal error of a start task, a `start()` decode, a re-check, a sync or a reset is the one it ends with, and
 * no store write, fallback or retry follows it (§5.5, §6.5; #579). Each test's fatal errors are distinct instances.
 */
internal class FirstFatalStepTest : OneCrlSeedFixture() {
    private val first = OutOfMemoryError("first")
    private val later = OutOfMemoryError("later")

    @AfterTest
    fun disarm() {
        throwOn = { null }
        storage.failRead = { null }
        storage.failWrite = { null }
    }

    private val CrliteRuntime.testEngine: TestEngine get() = engine as TestEngine

    private fun blob(key: String): Boolean = key.startsWith("${store.root}/blobs/")

    private fun oneCrlKeys(): Map<String, *> = contents().filterKeys { it.startsWith("onecrl/") }

    private fun assertNothingPending(runtime: CrliteRuntime) {
        val datasets = runtime.snapshot.snapshot.datasets
        assertFalse(datasets.values.any { it.pending }, "pending is cleared")
    }

    /** The archive's bytes whole, then a close that throws [t]. */
    private fun closing(
        bytes: ByteArray,
        t: Throwable,
    ): InputStream =
        object : ByteArrayInputStream(bytes) {
            override fun close(): Unit = throw t
        }

    /** Two stored generations, the newer one live and the other its `previous`. */
    private fun liveAndPrevious() {
        val previous = installedAt(ts - hour)
        val live = installedAt(ts)
        store.point(Pointer(live, previous))
        reset(keepStore = true)
    }

    @Test
    fun `a staging write and the archive's close both fatal - the first is the load's, its store failure counted`() {
        val scripted = Scripted(Seed().bytes())
        // The read takes 3 opens; the commit gate's pass is the 4th.
        scripted.fault = 3 to { closing(it, later) }
        storage.failWrite = { if (blob(it)) first else null }
        val load = assertIs<SeedLoad.Unreadable>(loader(scripted.source).load(now))
        assertEquals(4, scripted.opens, "the gate's pass was reached")
        assertSame(first, load.cause)
        assertEquals(1, load.storeFailures)
        assertEquals(emptySet(), store.generationNames())
    }

    /** A verifier that throws [first] on the OneCRL part's content signature once [armed]. */
    private inner class FatalOneCrl(
        private val inner: SignatureVerifier,
    ) : SignatureVerifier by inner {
        var armed = false

        override fun verify(
            sigAlg: ByteArray,
            spki: ByteArray,
            message: ByteArray,
            signature: ByteArray,
        ): VerifyResult {
            if (armed && "issuerName" in message.decodeToString()) throw first
            return inner.verify(sigAlg, spki, message, signature)
        }
    }

    @Test
    fun `a reset whose seed read ended fatal reads the OneCRL store no more, and fails with that error`() {
        val verifier = FatalOneCrl(this.verifier)
        val runtime = runtime(bytesSource(seed2()), verifier = verifier)
        start(runtime)
        val before = runtime.snapshot.snapshot
        verifier.armed = true
        var reads = 0
        storage.failRead = { if (it.startsWith("onecrl/")) later.also { reads++ } else null }
        val end = runtime.reset { now + hour }
        assertSame(first, end.fatal)
        assertSame(first, end.failure)
        assertEquals(0, reads, "no probe")
        assertSame(before, runtime.snapshot.snapshot)
    }

    private fun bytesSource(seed: Seed): SeedSource {
        val bytes = seed.bytes()
        return SeedSource.of { ByteArrayInputStream(bytes) }
    }

    @Test
    fun `a re-check after a fatal staging error does not run the OneCRL part's store step`() {
        val scripted = Scripted(seed2().bytes())
        storage.failRead = { if (it == "onecrl/all/current") IOException("disk") else null }
        val runtime = runtime(scripted.source)
        start(runtime)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId, "its store read is unresolved")
        scripted.bytes = Seed(ts = ts + hour, oneCrl = partAt(oneTs + hour)).bytes()
        storage.inner
            .names()
            .filter(::blob)
            .forEach(storage.inner::delete)
        val before = oneCrlKeys()
        var reads = 0
        storage.failRead = { if (it.startsWith("onecrl/")) later.also { reads++ } else null }
        storage.failWrite = { if (blob(it)) first else null }
        val step = runtime.syncStep(now + hour)
        assertEquals(SyncOutcome.FAILED, step.result.outcome)
        assertSame(first, step.result.cause)
        assertEquals(Dataset.CRLITE, step.result.dataset)
        assertEquals(0, reads)
        assertEquals(before, oneCrlKeys())
    }

    @Test
    fun `a re-check's fatal store failure stays its result's cause under a logger that throws a fatal error`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = runtime(scripted.source)
        start(runtime)
        scripted.bytes = Seed(ts = ts + hour, oneCrl = partAt(oneTs + hour)).bytes()
        storage.failWrite = { if (it.startsWith("${store.root}/generations/")) first else null }
        throwOn = { if ("the sync counted" in it) later else null }
        val step = runtime.syncStep(now + hour)
        assertSame(first, step.result.cause)
        assertEquals(listOf<Throwable>(later), first.suppressed.toList())
    }

    @Test
    fun `the start task's OneCRL part writes nothing after a fatal CRLite staging error`() {
        storage.failWrite = { if (blob(it)) first else null }
        val runtime = runtime(seed2())
        val end = runtime.startTaskWithSync(runtime.startSeed(false, now)) { now }
        assertSame(first, end.fatal)
        assertEquals(emptyMap<String, Any>(), oneCrlKeys())
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertNothingPending(runtime)
    }

    @Test
    fun `a fatal prepare of the stored live ends the start task - previous is not tried, the failure counted`() {
        liveAndPrevious()
        val runtime = runtime(SeedSource.none())
        runtime.testEngine.onPrepare = { throw if (runtime.testEngine.prepared.size == 1) first else later }
        val end = runtime.startTaskWithSync(loadSeed = false) { now }
        assertSame(first, end.fatal)
        assertEquals(1, runtime.testEngine.prepared.size, "no fallback")
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertEquals(1, runtime.startStoreFailures)
        assertTrue(runtime.storeReadUnresolved, "the first sync re-reads it")
        assertNothingPending(runtime)
    }

    @Test
    fun `a fatal prepare of an adoptee ends the start task - no other candidate, no seed, nothing written`() {
        installedAt(ts + hour)
        installedAt(ts + 2 * hour)
        storage.inner.delete(pointerKey)
        reset(keepStore = true)
        val before = contents()
        val runtime = runtime(Seed())
        runtime.testEngine.onPrepare = { throw if (runtime.testEngine.prepared.size == 1) first else later }
        val end = runtime.startTaskWithSync(runtime.startSeed(false, now)) { now }
        assertSame(first, end.fatal)
        assertEquals(listOf("${ts + 2 * hour}/${delta.id}"), runtime.testEngine.prepared)
        assertEquals(before, contents())
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertEquals(1, runtime.startStoreFailures)
    }

    @Test
    fun `a sole ONECRL decode whose archive read is fatal leaves start() with that error, not SEED_UNREADABLE`() {
        val scripted = Scripted(seed2().bytes())
        // The header takes 2 opens; the body's read is the 3rd.
        scripted.fault = 2 to { closing(it, first) }
        val runtime = runtime(scripted.source)
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = false, soleOneCrl = true))
        assertSame(first, assertFailsWith<OutOfMemoryError> { runtime.decodeSeed(now) })
        assertEquals(emptyMap<String, Any>(), oneCrlKeys())
    }

    @Test
    fun `the start task ends with its first fatal error whatever its log lines throw, and clears pending`() {
        for (line in listOf("the start task's store step threw", "NO_DATA rejects every handshake")) {
            reset()
            liveAndPrevious()
            val runtime = runtime(Seed(ts = ts - 2 * hour))
            // A stored live: the sole seed's load is the start task's, which then reports the missing generation.
            assertEquals(SeedStep.LOADER, runtime.startSeedHeader(soleSeed = true), line)
            runtime.testEngine.onPrepare = { throw first }
            var thrown = 0
            throwOn = { if (line in it) later.also { thrown++ } else null }
            assertSame(first, runtime.startTaskWithSync(loadSeed = true) { now }.fatal, line)
            assertEquals(1, thrown, line)
            assertNothingPending(runtime)
            throwOn = { null }
        }
    }

    @Test
    fun `a logger's fatal error over a start step's plain throw ends the task, with pending cleared`() {
        val runtime = runtime(SeedSource.none(), Server())
        throwOn = { if ("the clock threw" in it) first else null }
        val end = runtime.startTaskWithSync(loadSeed = false) { error("clock") }
        assertSame(first, end.fatal)
        assertNothingPending(runtime)
    }

    @Test
    fun `a sync's fatal install failure stays its cause when logging it throws a fatal error`() {
        val engine = TestEngine().apply { onPrepare = { throw first } }
        throwOn = { if (SyncStopReason.ENGINE_FAILED.name in it) later else null }
        val run = sync(Server(), engine = engine)
        assertEquals(SyncStopReason.ENGINE_FAILED, run.result.stopReason)
        assertSame(first, run.result.cause)
    }

    @Test
    fun `a sync step returns the fatal install failure, not the fatal error of reporting it`() {
        val runtime = runtime(SeedSource.none(), Server())
        runtime.testEngine.onPrepare = { throw first }
        throwOn = { if ("the sync counted" in it) later else null }
        val end = runtime.startTaskWithSync(loadSeed = false) { now }
        assertSame(first, assertNotNull(end.firstSync).cause)
        assertSame(first, end.fatal)
    }

    @Test
    fun `close() at the start task's OneCRL pointer flip lets the admitted commit finish, and no sync starts`() {
        val server = Server()
        val runtime = runtime(seed2(), server)
        storage.failWrite = {
            if (it == "onecrl/all/current") runtime.cancelSyncs()
            null
        }
        runtime.startTask(runtime.startSeed(false, now)) { now }
        assertIs<StoreRead.Found<*>>(oneCrlStore.pointer())
        assertIs<StoreRead.Found<*>>(oneCrlStore.updater(now), "updater.json with the pointer")
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId)
        assertTrue(assertNotNull(runtime.dataset(Dataset.CRLITE)).fromSeed, "one publish carries both")
        assertEquals(emptyList(), server.fetcher.requests)
        assertNothingPending(runtime)
    }

    @Test
    fun `close() signalled while the first sync's clock is read starts no sync`() {
        val server = Server()
        val runtime = runtime(SeedSource.none(), server)
        var stored = false
        val end =
            runtime.startTaskWithSync(loadSeed = false, afterStoreStep = { stored = true }) {
                if (stored) runtime.cancelSyncs()
                now
            }
        assertTrue(stored)
        assertNull(end.firstSync)
        assertEquals(emptyList(), server.fetcher.requests)
        assertEquals(emptyMap<String, Any>(), contents(), "no updater record")
    }

    @Test
    fun `close() before the start task's OneCRL part writes stops it, with nothing published`() {
        val server = Server()
        val runtime = runtime(seed2(), server)
        runtime.testEngine.onPrepare = { runtime.cancelSyncs() }
        runtime.startTask(runtime.startSeed(false, now)) { now }
        assertFalse(Thread.currentThread().isInterrupted, "the signal alone")
        assertEquals(emptyMap<String, Any>(), oneCrlKeys())
        assertIs<StoreRead.Absent>(store.pointer())
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(1, runtime.testEngine.closed.size, "the candidate is discarded")
        assertEquals(emptyList(), server.fetcher.requests)
    }
}
