// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)
// The tests set the dispatcher under test explicitly; that is the injection.
@file:Suppress("InjectDispatcher")

package dev.revokt.engine.runtime

import dev.revokt.ChromeCrlSet
import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.FetchResponse
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.engine.crlset.CrlSetClient
import dev.revokt.engine.crlset.CrlSetFixture
import dev.revokt.engine.crlset.CrlSetStore
import dev.revokt.engine.crlset.CrlSetSync
import dev.revokt.engine.crlset.CrxArchive
import dev.revokt.engine.fetch.ScriptedFetcher
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.PollSchedule
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import dev.revokt.engine.verify.crx.TestCrx
import dev.revokt.verify.JcaSignatureVerifier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The CRLSet source in the runtime, the #557 follow-up review's cases (crlset.md, B168): result attribution of a
 * successful step, cancellation at each boundary (request admission, staging, the commit point), the inactive CRLite
 * store, the fatal re-read's attribution and the gate's earliest success.
 */
internal class CrliteRuntimeCrlSetCancelTest : CrlSetRuntimeFixture() {
    @Test
    fun `an install's own status stands beside the other source's 204`() {
        val server = Server(ts = ts + 2 * hour)
        val runtime = runtime(Counted { Seed().bytes() }.source, server)
        val now = ts + 3 * hour
        runtime.startTaskWithSync(loadSeed = true) { now }
        server.ts += hour
        check = { response(204) }
        val step = runtime.syncStep(now + 7 * hour)
        assertEquals(SyncOutcome.INSTALLED, step.result.outcome, "${step.result}")
        assertEquals(source.sourceId, step.result.sourceId)
        assertEquals(200, step.result.httpStatus, "Remote Settings' install, not the CRLSet's 204")
        // All UNCHANGED: the last response's status, the CRLSet's 204.
        val unchanged = runtime.syncStep(now + 14 * hour)
        assertEquals(SyncOutcome.UNCHANGED, unchanged.result.outcome, "${unchanged.result}")
        assertEquals(204, unchanged.result.httpStatus)
    }

    @Test
    fun `a cancel after the generation write writes no updater json, commits nothing, keeps the staged CRX`() {
        val runtime = runtime(seed = null, server = null)
        storage.failWrite = { k ->
            if (k.startsWith("crlset/full/generations/")) Thread.currentThread().interrupt()
            null
        }
        try {
            val result = assertNotNull(runtime.startTaskWithSync(loadSeed = false) { ts + hour }.firstSync)
            assertTrue(Thread.currentThread().isInterrupted, "the loader's interrupt stays set")
            assertEquals(SyncStopReason.INTERNAL_ERROR, result.stopReason, "$result")
            assertTrue(result.cause is dev.revokt.engine.update.InstallCancelled, "${result.cause}")
        } finally {
            Thread.interrupted()
            storage.failWrite = { null }
        }
        assertNull(
            runtime.snapshot.snapshot.datasets[Dataset.CRLSET]
                ?.generationId,
        )
        assertTrue(crlSetStore().pointer() !is StoreRead.Found)
        assertTrue(crlSetStore().updater(ts) !is StoreRead.Found)
        assertEquals(
            setOf(CrlSetFixture.sha256Hex(crx)),
            crlSetStore().generationNames(),
            "staged, named by no pointer",
        )
    }

    @Test
    fun `a cancel after the commit point lets the install finish`() {
        val runtime = runtime(seed = null, server = null)
        storage.failWrite = { k ->
            if (k == "crlset/full/current") Thread.currentThread().interrupt()
            null
        }
        try {
            val result = assertNotNull(runtime.startTaskWithSync(loadSeed = false) { ts + hour }.firstSync)
            assertEquals(SyncOutcome.INSTALLED, result.outcome, "$result")
        } finally {
            Thread.interrupted()
            storage.failWrite = { null }
        }
        assertEquals(CrlSetFixture.sha256Hex(crx), (crlSetStore().pointer() as StoreRead.Found).value.live)
        assertEquals(100L, crlSetUpdater().watermarkMillis)
    }

    @Test
    fun `a flip the interrupted storage refuses after the commit point is a store failure, not a cancel`() {
        val runtime = runtime(seed = null, server = null)
        storage.failWrite = { k ->
            if (k == "crlset/full/current") {
                Thread.currentThread().interrupt()
                java.io.InterruptedIOException("interrupted")
            } else {
                null
            }
        }
        try {
            val result = assertNotNull(runtime.startTaskWithSync(loadSeed = false) { ts + hour }.firstSync)
            assertEquals(SyncStopReason.STORE_FAILED, result.stopReason, "$result")
        } finally {
            Thread.interrupted()
            storage.failWrite = { null }
        }
        // Published at the commit point; the next sync re-flips the pointer to it.
        assertEquals(
            "100",
            runtime.snapshot.snapshot.datasets[Dataset.CRLSET]
                ?.generationId,
        )
        assertTrue(crlSetStore().pointer() !is StoreRead.Found)
    }

    @Test
    fun `close's signal stops the step even when the loader's interrupt was lost`() {
        val server = Server(ts = ts + 2 * hour)
        val runtime = runtime(Counted { Seed().bytes() }.source, server)
        // An inline executor's fetch swallowed the interrupt: only the lifecycle signal says close() ran.
        server.prefixed[base] = {
            runtime.cancelSyncs()
            response(503)
        }
        runtime.startTaskWithSync(loadSeed = true) { ts + 3 * hour }
        assertFalse(Thread.currentThread().isInterrupted)
        assertTrue(crlFetcher.requests.isEmpty(), "no CRLSet request after the cancelled first source")
    }

    @Test
    fun `an inactive CRLite store whose read throws does not hold the gate of a CRLSet-only runtime`() {
        storage.failRead = { if (it == "crlite/compat/current") java.io.IOException("unreadable") else null }
        val runtime = runtime(seed = null, server = null, channel = CrliteChannel.COMPAT)
        val now = ts + hour
        val first = assertNotNull(runtime.startTaskWithSync(loadSeed = false) { now }.firstSync)
        assertEquals(SyncOutcome.INSTALLED, first.outcome, "$first")
        assertNotNull(runtime.skipUntilMillis(now + hour), "a recent CRLSet success skips")
        storage.failRead = { null }
    }

    @Test
    fun `a fatal error of the CRLSet re-read is returned for the loader to rethrow, with the re-read backoff`() {
        storage.failRead = { if (it == "crlset/full/current") java.io.IOException("unreadable") else null }
        val runtime = runtime(seed = null, server = null)
        val now = ts + hour
        runtime.startTaskWithSync(loadSeed = false) { now }
        val oom = OutOfMemoryError("injected")
        storage.failRead = { if (it == "crlset/full/current") oom else null }
        val step = runtime.syncStep(now + hour)
        assertEquals(SyncStopReason.INTERNAL_ERROR, step.result.stopReason)
        assertEquals(oom, step.fatal)
        assertEquals(now + hour + 30 * minute, step.nextAtMillis, "the second consecutive unresolved re-read")
        storage.failRead = { null }
    }

    @Test
    fun `the gate measures from the earliest success of the sources that sync`() {
        val server = Server(ts = ts + 2 * hour)
        val runtime = runtime(Counted { Seed().bytes() }.source, server)
        val now = ts + 3 * hour
        runtime.startTaskWithSync(loadSeed = true) { now }
        assertNotNull(runtime.skipUntilMillis(now + hour), "both succeeded an hour ago")
        // The CRLSet's last success seven hours before: the earliest is due.
        crlSetStore().writeUpdater(crlSetUpdater().copy(datasetLastSuccessAtMillis = now - 7 * hour), now)
        assertNull(runtime.skipUntilMillis(now + hour), "the CRLSet's older success makes the trigger due")
        // Remote Settings' older instead: due too.
        crlSetStore().writeUpdater(crlSetUpdater().copy(datasetLastSuccessAtMillis = now), now)
        store.writeUpdater(updater(now).copy(datasetLastSuccessAtMillis = now - 7 * hour), now)
        assertNull(runtime.skipUntilMillis(now + hour))
    }

    @Test
    fun `a fatal error raised while reporting a re-read stays with that step, not the next`() {
        storage.failRead = { if (it == "crlset/full/current") java.io.IOException("unreadable") else null }
        val runtime = runtime(seed = null, server = null)
        val now = ts + hour
        runtime.startTaskWithSync(loadSeed = false) { now }
        val reread = OutOfMemoryError("re-read")
        val logged = OutOfMemoryError("logger")
        storage.failRead = { if (it == "crlset/full/current") reread else null }
        throwOn = { if ("the store re-read threw" in it) logged else null }
        val first = runtime.syncStep(now + hour)
        assertSame(reread, first.fatal, "the first of the two")
        throwOn = { null }
        storage.failRead = { null }
        val second = runtime.syncStep(now + 2 * hour)
        assertEquals(SyncOutcome.INSTALLED, second.result.outcome, "${second.result}")
        assertNull(second.fatal, "the earlier step's fatal error is not this one's")
    }

    @Test
    fun `a request dispatched before close's signal and run after it never enters the fetcher`() {
        val closed =
            java.util.concurrent.atomic
                .AtomicBoolean()
        // A controlled dispatcher: each task is queued, the signal is set, and only then does the task run, on its
        // own thread, so every loader-side check has passed and only the check inside the dispatched work can refuse.
        val dispatched =
            java.util.concurrent.atomic
                .AtomicInteger()
        val io =
            java.util.concurrent.Executor { task ->
                dispatched.incrementAndGet()
                Thread {
                    closed.set(true)
                    task.run()
                }.start()
            }
        val caps =
            CrliteRuntime.FetchCaps(
                dev.revokt.RevoktLimits.MAX_FILTER_BYTES,
                dev.revokt.RevoktLimits.MAX_JSON_BYTES,
                dev.revokt.RevoktLimits.MAX_X5U_BYTES,
                dev.revokt.RevoktLimits.MAX_CHANGESET_RECORDS,
            )
        val ref =
            dev.revokt.engine.update
                .SnapshotRef(emptySnapshot(false, false, 0, listOf(Dataset.CRLSET)))
        val sync =
            crlSetSyncOf(
                crlSetSource,
                crlFetcher,
                io.asCoroutineDispatcher(),
                caps,
                JcaSignatureVerifier(),
                logger,
            )(ref, storage) { closed.get() }
        val run = sync.syncOnce(ts)
        assertEquals(1, dispatched.get(), "the update check was dispatched")
        assertTrue(crlFetcher.requests.isEmpty(), "the dispatched work never entered the fetcher")
        assertEquals(SyncStopReason.INTERNAL_ERROR, run.result.stopReason, "${run.result}")
        assertTrue(run.result.cause is dev.revokt.engine.update.InstallCancelled, "${run.result.cause}")
        assertTrue(crlSetStore().updater(ts) !is StoreRead.Found, "nothing written")
    }
}
