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
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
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
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The CRLSet source in the runtime (crlset.md, B168): its own start-task recovery, its sync after Remote Settings in one
 * step, the merged result, the earlier of the two next times, its own `updater.json` entry, and a CRLSet that polls
 * alone or after the seed re-check. `CrlSetSyncTest`'s "the source's state is its own `sourceId` entry beside Remote
 * Settings'" row is here.
 */
internal class CrliteRuntimeCrlSetTest : SeedFixture() {
    private val crlSetSource =
        ChromeCrlSet.FULL
            .newBuilder()
            .crlSetKeySha256(TestCrx.crlSetPin)
            .publisherKeySha256(TestCrx.publisherPin)
            .build()

    /** The CRLSet's update check answer; the CRX at [CrlSetFixture.CRX_URL] is [crx]. */
    private var check: () -> FetchResponse = { response(302, ByteArray(0), "Location" to CrlSetFixture.CRX_URL) }
    private var crx: ByteArray = CrlSetFixture.crx(100)

    /** Every request either source made, in order, tagged by source. */
    private val order = java.util.concurrent.ConcurrentLinkedQueue<String>()

    /** Runs before each CRLSet request, on the fetch thread. */
    private var onCrlRequest: () -> Unit = {}

    private val crlFetcher =
        ScriptedFetcher { request ->
            order += "crlset"
            onCrlRequest()
            if (request.url == CrlSetFixture.CRX_URL) response(200, crx) else check()
        }

    private fun crlSet(): (dev.revokt.engine.update.SnapshotRef, dev.revokt.engine.store.StorageBackend) -> CrlSetSync =
        { ref, backend ->
            CrlSetSync(
                CrlSetClient(crlSetSource, crlFetcher, Dispatchers.Default),
                CrlSetStore(backend, crlSetSource, JcaSignatureVerifier(), CrxArchive.MAX_CRX_BYTES),
                ref,
                logger,
            )
        }

    private fun runtime(
        seed: SeedSource?,
        server: Server?,
        channel: CrliteChannel? = CrliteChannel.COMPAT.takeIf { seed != null || server != null },
        random: Random = Random(7),
    ): CrliteRuntime {
        val rsFetcher =
            server?.let { s ->
                dev.revokt.HttpFetcher { request ->
                    order += "rs"
                    s.fetcher.fetch(request)
                }
            }
        return CrliteRuntime(
            seed = seed,
            channel = channel,
            crlite = seed != null || server != null,
            fetchingSource = server != null,
            engine = TestEngine(),
            verifier = verifier,
            policy = RevoktPolicy.DEFAULT,
            pinnedRootSpkis = pinned,
            storage = storage,
            logger = logger,
            client = rsFetcher?.let { client(it, source) },
            random = random,
            crlSet = crlSet(),
        )
    }

    private val jitter = PollSchedule.jitterMillis(Random(7))

    private fun crlSetUpdater() =
        (
            CrlSetStore(
                storage,
                crlSetSource,
                JcaSignatureVerifier(),
                CrxArchive.MAX_CRX_BYTES,
            ).updater(ts) as StoreRead.Found
        ).value.record

    @Test
    fun `a CRLSet with no Remote Settings source polls only the CRLSet`() {
        val runtime = runtime(seed = null, server = null)
        assertTrue(runtime.polls)
        assertTrue(assertNotNull(runtime.snapshot.snapshot.datasets[Dataset.CRLSET]).pending)
        assertNull(runtime.snapshot.snapshot.datasets[Dataset.CRLITE])
        val now = ts + hour
        val end = runtime.startTaskWithSync(loadSeed = false) { now }
        val first = assertNotNull(end.firstSync)
        assertEquals(SyncOutcome.INSTALLED, first.outcome, "$first")
        assertEquals(mapOf(Dataset.CRLSET to "100"), first.installed)
        assertEquals("chrome-crlset", first.sourceId)
        val live = assertNotNull(runtime.snapshot.snapshot.datasets[Dataset.CRLSET])
        assertEquals("100", live.generationId)
        assertFalse(live.pending)
        assertEquals(now + 6 * hour + jitter, end.nextAtMillis)
        // Only the CRLSet was fetched.
        assertTrue(crlFetcher.requests.isNotEmpty())
        assertTrue(storage.inner.names().none { it.startsWith("crlite/") }, "${storage.inner.names()}")
    }

    @Test
    fun `the source's state is its own sourceId entry beside Remote Settings'`() {
        val server = Server(ts = ts + 2 * hour)
        val runtime = runtime(Counted { Seed().bytes() }.source, server)
        val now = ts + 3 * hour
        val end = runtime.startTaskWithSync(loadSeed = true) { now }
        val first = assertNotNull(end.firstSync)
        assertEquals(SyncOutcome.INSTALLED, first.outcome, "$first")
        assertEquals(setOf(Dataset.CRLITE, Dataset.CRLSET), first.installed.keys)
        assertEquals(setOf(source.sourceId), updater(now).sources.keys)
        assertEquals(setOf("chrome-crlset"), crlSetUpdater().sources.keys)
        assertEquals(100L, crlSetUpdater().watermarkMillis)
        assertEquals(
            "100",
            runtime.snapshot.snapshot.datasets[Dataset.CRLSET]
                ?.generationId,
        )
    }

    @Test
    fun `a failed CRLSet sync fails the step with its code and the earlier next time`() {
        val server = Server(ts = ts + 2 * hour)
        val runtime = runtime(Counted { Seed().bytes() }.source, server)
        check = { response(500) }
        val now = ts + 3 * hour
        val end = runtime.startTaskWithSync(loadSeed = true) { now }
        val first = assertNotNull(end.firstSync)
        // Remote Settings installed; the CRLSet's FAILED wins the merge (§7.1 order), its installs kept.
        assertEquals(SyncOutcome.FAILED, first.outcome)
        assertEquals(SyncFailure.UPDATE_CHECK, first.failure)
        assertEquals(Dataset.CRLSET, first.dataset)
        assertEquals("chrome-crlset", first.sourceId)
        assertEquals(500, first.httpStatus)
        assertEquals(setOf(Dataset.CRLITE), first.installed.keys)
        // The CRLSet's failure backoff (15 min), earlier than Remote Settings' 6 h.
        assertEquals(now + 15 * 60_000L, end.nextAtMillis)
        assertEquals(1, crlSetUpdater().sources.getValue("chrome-crlset").consecutiveFailures)
        assertEquals(0, updater(now).sources.getValue(source.sourceId).consecutiveFailures)
        assertTrue(
            assertNotNull(runtime.snapshot.snapshot.datasets[Dataset.CRLSET]).let {
                !it.pending &&
                    it.generationId == null
            },
        )
    }

    @Test
    fun `with a seed and no Remote Settings source, a sync re-checks the seed, then syncs the CRLSet`() {
        val runtime = runtime(Counted { Seed().bytes() }.source, server = null)
        assertTrue(runtime.polls)
        val now = ts + hour
        runtime.startTaskWithSync(loadSeed = true) { now }
        crx = CrlSetFixture.crx(101)
        val step = runtime.syncStep(now + 7 * hour)
        // The seed is not newer than the live seed generation: UNCHANGED; the CRLSet installs 101.
        assertEquals(SyncOutcome.INSTALLED, step.result.outcome, "${step.result}")
        assertEquals(mapOf(Dataset.CRLSET to "101"), step.result.installed)
        // The seed re-check polls nothing, so the next time is the CRLSet's.
        val next = assertNotNull(step.nextAtMillis)
        assertTrue(next >= now + 13 * hour && next < now + 13 * hour + 36 * 60_000L, "$next")
    }

    @Test
    fun `the due-time gate reads the CRLSet's success and store step`() {
        val now = ts + hour
        val runtime = runtime(seed = null, server = null)
        // Before the store step: the CRLSet served no live generation, so every trigger is due.
        assertNull(runtime.skipUntilMillis(now))
        runtime.startTaskWithSync(loadSeed = false) { now }
        assertNotNull(runtime.skipUntilMillis(now + hour), "a success an hour ago skips")
        // A restart that loads the stored CRLSet as live skips too; one whose updater.json is gone is due.
        val restarted = runtime(seed = null, server = null)
        restarted.startTaskWithSync(loadSeed = false, skipFirst = { true }) { now + 2 * hour }
        assertNotNull(restarted.skipUntilMillis(now + 2 * hour))
        storage.inner.delete("crlset/full/updater.json")
        assertNull(restarted.skipUntilMillis(now + 2 * hour))
    }

    // The #557 review's cases.

    private val minute = 60_000L

    private fun crlSetStore() = CrlSetStore(storage, crlSetSource, JcaSignatureVerifier(), CrxArchive.MAX_CRX_BYTES)

    @Test
    fun `a Remote Settings failure with no request keeps its null status beside an installing CRLSet`() {
        val server = Server(ts = ts + 2 * hour)
        storage.failRead = { if (it == "crlite/compat/current") java.io.IOException("unreadable") else null }
        val runtime = runtime(Counted { Seed().bytes() }.source, server)
        val first = assertNotNull(runtime.startTaskWithSync(loadSeed = true) { ts + 3 * hour }.firstSync)
        assertEquals(SyncFailure.STORE_FAILED, first.failure, "$first")
        assertEquals(source.sourceId, first.sourceId)
        assertNull(first.httpStatus, "Remote Settings made no request: the CRLSet's 200 is not its status")
        assertEquals(mapOf(Dataset.CRLSET to "100"), first.installed)
        assertTrue(server.fetcher.requests.isEmpty())
    }

    @Test
    fun `each source's backoff holds only that source, and both failing report Remote Settings' failure`() {
        val server = Server(ts = ts + 2 * hour)
        val runtime = runtime(Counted { Seed().bytes() }.source, server)
        val now = ts + 3 * hour
        runtime.startTaskWithSync(loadSeed = true) { now }
        // Remote Settings under a persisted backoff while the CRLSet installs.
        val far = now + 20 * hour
        store.writeUpdater(
            updater(now).let { r ->
                r.copy(sources = r.sources.mapValues { it.value.copy(backoffUntilMillis = far) })
            },
            now,
        )
        crx = CrlSetFixture.crx(101)
        val rsHeld = runtime.syncStep(now + 7 * hour)
        assertEquals(SyncFailure.BACKOFF, rsHeld.result.failure, "${rsHeld.result}")
        assertEquals(source.sourceId, rsHeld.result.sourceId)
        assertEquals(mapOf(Dataset.CRLSET to "101"), rsHeld.result.installed)
        assertNull(crlSetUpdater().sources.getValue("chrome-crlset").backoffUntilMillis)
        // The CRLSet under a persisted backoff while Remote Settings installs a newer changeset.
        store.writeUpdater(
            updater(now).let { r ->
                r.copy(sources = r.sources.mapValues { it.value.copy(backoffUntilMillis = null) })
            },
            now,
        )
        crlSetStore().writeUpdater(
            crlSetUpdater().let { r ->
                r.copy(sources = r.sources.mapValues { it.value.copy(backoffUntilMillis = far) })
            },
            now,
        )
        server.ts += hour
        val crlHeld = runtime.syncStep(now + 8 * hour)
        assertEquals(SyncFailure.BACKOFF, crlHeld.result.failure, "${crlHeld.result}")
        assertEquals("chrome-crlset", crlHeld.result.sourceId)
        assertEquals(setOf(Dataset.CRLITE), crlHeld.result.installed.keys)
        // Both failing: Remote Settings' failure wins, and each source counts its own.
        crlSetStore().writeUpdater(
            crlSetUpdater().let { r ->
                r.copy(sources = r.sources.mapValues { it.value.copy(backoffUntilMillis = null) })
            },
            now,
        )
        server.overrides[monitor] = { response(500) }
        check = { response(500) }
        order.clear()
        val both = runtime.syncStep(now + 9 * hour)
        assertEquals(SyncFailure.CHANGESET_FETCH, both.result.failure, "${both.result}")
        assertEquals(source.sourceId, both.result.sourceId)
        assertEquals(500, both.result.httpStatus)
        assertEquals(1, updater(now + 9 * hour).sources.getValue(source.sourceId).consecutiveFailures)
        assertEquals(1, crlSetUpdater().sources.getValue("chrome-crlset").consecutiveFailures)
        val rsBackoff = updater(now + 9 * hour).sources.getValue(source.sourceId).backoffUntilMillis
        val crlBackoff = crlSetUpdater().sources.getValue("chrome-crlset").backoffUntilMillis
        assertEquals(now + 9 * hour + 15 * minute, rsBackoff)
        assertEquals(now + 9 * hour + 15 * minute, crlBackoff)
        // Remote Settings' requests all come before the CRLSet's.
        assertEquals(listOf("rs", "crlset"), order.toList().distinct())
        assertEquals("rs", order.first())
    }

    @Test
    fun `CRLSet failures leave signedSourceFailing to Remote Settings`() {
        val server = Server(ts = ts + 2 * hour)
        val runtime = runtime(Counted { Seed().bytes() }.source, server)
        check = { response(500) }
        var now = ts + 3 * hour
        runtime.startTaskWithSync(loadSeed = true) { now }
        repeat(3) {
            now += 7 * hour
            runtime.syncStep(now)
        }
        assertTrue(crlSetUpdater().sources.getValue("chrome-crlset").consecutiveFailures >= 3)
        val state =
            runtime.state(
                dev.revokt.RevoktLifecycle.STARTED,
                dev.revokt.Enforcement.ENFORCE,
                emptyList(),
                null,
                now,
            )
        assertFalse(state.signedSourceFailing)
    }

    @Test
    fun `with a seed and no Remote Settings source the step re-opens the seed before the CRLSet`() {
        val counted = Counted { Seed().bytes() }
        val runtime = runtime(counted.source, server = null)
        val now = ts + hour
        runtime.startTaskWithSync(loadSeed = true) { now }
        val opens = counted.opens
        crx = CrlSetFixture.crx(101)
        val seedRead =
            java.util.concurrent.atomic
                .AtomicInteger()
        onCrlRequest = { seedRead.set(counted.opens) }
        runtime.syncStep(now + 7 * hour)
        assertTrue(counted.opens > opens, "the seed re-check re-opened the seed")
        assertEquals(counted.opens, seedRead.get(), "every open came before the CRLSet's first request")
    }

    @Test
    fun `a completed CRLSet install survives a throw in its scheduling`() {
        val throwing =
            object : Random() {
                override fun nextBits(bitCount: Int): Int = error("random")
            }
        val runtime = runtime(seed = null, server = null, random = throwing)
        val now = ts + hour
        val first = assertNotNull(runtime.startTaskWithSync(loadSeed = false) { now }.firstSync)
        val end = runtime.syncStep(now + 7 * hour)
        assertEquals(SyncOutcome.INSTALLED, first.outcome, "$first")
        assertEquals(mapOf(Dataset.CRLSET to "100"), first.installed)
        assertNull(first.cause)
        assertEquals(
            "100",
            runtime.snapshot.snapshot.datasets[Dataset.CRLSET]
                ?.generationId,
        )
        assertEquals(now + 7 * hour + 15 * minute, end.nextAtMillis)
    }

    @Test
    fun `a cancelled loader starts no CRLSet request after the first source, and commits no CRLSet install`() {
        val server = Server(ts = ts + 2 * hour)
        val runtime = runtime(Counted { Seed().bytes() }.source, server)
        val loader = Thread.currentThread()
        try {
            // close() interrupts the loader while Remote Settings' fetch is in flight.
            server.prefixed[base] = {
                loader.interrupt()
                response(503)
            }
            runtime.startTaskWithSync(loadSeed = true) { ts + 3 * hour }
            assertTrue(crlFetcher.requests.isEmpty(), "the second source never started")
        } finally {
            Thread.interrupted()
        }
        // A cancel that lands once the CRX verified, as the install reads the pointer: nothing written, published or
        // flipped (a cancel during the verification itself ends the read with okio's InterruptedIOException instead).
        var pointerReads = 0
        storage.failRead = { k ->
            if (k == "crlset/full/current" && ++pointerReads == 2) Thread.currentThread().interrupt()
            null
        }
        val cancelled = runtime(seed = null, server = null)
        try {
            val step = cancelled.startTaskWithSync(loadSeed = false) { ts + 3 * hour }
            val result = assertNotNull(step.firstSync)
            assertEquals(SyncFailure.INTERNAL_ERROR, result.failure, "$result")
            assertTrue(result.cause is dev.revokt.engine.update.InstallCancelled, "${result.cause}")
            assertNull(
                cancelled.snapshot.snapshot.datasets[Dataset.CRLSET]
                    ?.generationId,
            )
            Thread.interrupted()
            storage.failRead = { null }
            assertTrue(crlSetStore().pointer() !is StoreRead.Found, "the pointer never flipped")
            assertTrue(crlSetStore().generationNames().isEmpty(), "no generation file written")
        } finally {
            Thread.interrupted()
            storage.failRead = { null }
        }
    }

    @Test
    fun `the gate of a CRLSet-only runtime skips after a success, with or without a channel`() {
        for (channel in listOf(null, CrliteChannel.COMPAT)) {
            storage.inner.names().forEach(storage.inner::delete)
            val runtime = runtime(seed = null, server = null, channel = channel)
            val now = ts + hour
            runtime.startTaskWithSync(loadSeed = false) { now }
            assertNotNull(runtime.skipUntilMillis(now + hour), "channel $channel: a success an hour ago skips")
            assertNotNull(runtime.skipUntilMillis(now + 2 * hour), "channel $channel: still held off")
        }
    }

    @Test
    fun `a restart's gate skips beside a healthy store and stays due beside a store that needs healing`() {
        val first = runtime(seed = null, server = null)
        val now = ts + hour
        first.startTaskWithSync(loadSeed = false) { now }
        crx = CrlSetFixture.crx(101)
        first.syncStep(now + 2 * hour)
        check = { response(204) }
        val restartAt = now + 3 * hour

        fun restart(): CrliteRuntime.StartTaskEnd {
            crlFetcher.requests.clear()
            return runtime(seed = null, server = null).startTaskWithSync(loadSeed = false) { restartAt }
        }
        // Healthy: the success an hour ago skips the first sync, and the restart makes no request.
        val healthy = restart()
        assertTrue(healthy.skipped, "a recent success beside a live generation skips")
        assertTrue(crlFetcher.requests.isEmpty())
        // Recovery to previous beside the same recent success: due.
        val pointer = (crlSetStore().pointer() as StoreRead.Found).value
        val live = storage.inner.read("crlset/full/generations/${pointer.live}")!!
        storage.inner.write("crlset/full/generations/${pointer.live}", ByteArray(3))
        val previous = restart()
        assertFalse(previous.skipped, "served previous: the first sync runs")
        assertTrue(crlFetcher.requests.isNotEmpty())
        // Heal it again for the next cases.
        storage.inner.write("crlset/full/generations/${pointer.live}", live)
        crlSetStore().point(pointer)
        // An unresolved pointer read: due, and the re-read fetches nothing.
        storage.failRead = { if (it == "crlset/full/current") java.io.IOException("unreadable") else null }
        val unresolved = restart()
        assertFalse(unresolved.skipped)
        assertEquals(SyncFailure.STORE_FAILED, unresolved.firstSync?.failure)
        assertTrue(crlFetcher.requests.isEmpty())
        storage.failRead = { null }
        // A malformed updater.json beside a live generation: due.
        storage.inner.write("crlset/full/updater.json", "{".encodeToByteArray())
        val malformed = restart()
        assertFalse(malformed.skipped, "malformed updater.json: the first sync runs")
    }

    @Test
    fun `a failed reset of a CRLSet-only runtime keeps the next trigger due`() {
        val runtime = runtime(seed = null, server = null)
        val now = ts + hour
        runtime.startTaskWithSync(loadSeed = false) { now }
        assertNotNull(runtime.skipUntilMillis(now + hour))
        // The pointer goes, updater.json's recent success stays: the delete of the generation throws.
        storage.failDelete = { if ("/generations/" in it) java.io.IOException("the disk refused") else null }
        runtime.reset { now + hour }
        storage.failDelete = { null }
        assertNull(runtime.skipUntilMillis(now + hour), "the healing sync is never skipped")
    }

    @Test
    fun `unresolved CRLSet re-reads back off 15 min doubling to 6 h, and reset on resolve`() {
        storage.failRead = { if (it == "crlset/full/current") java.io.IOException("unreadable") else null }
        val runtime = runtime(seed = null, server = null)
        var now = ts + hour
        val first = runtime.startTaskWithSync(loadSeed = false) { now }
        assertEquals(now + 15 * minute, first.nextAtMillis)
        val waits =
            (2..6).map {
                now += hour
                runtime.syncStep(now).nextAtMillis!! - now
            }
        assertEquals(listOf(30, 60, 120, 240, 360).map { it * minute }, waits)
        assertTrue(crlFetcher.requests.isEmpty())
        storage.failRead = { null }
        now += hour
        val resolved = runtime.syncStep(now)
        assertEquals(SyncOutcome.INSTALLED, resolved.result.outcome, "${resolved.result}")
        storage.failRead = { if (it == "crlset/full/current") java.io.IOException("unreadable") else null }
    }

    @Test
    fun `the raised cap reaches the CRX fetch and the store through the production factory`() {
        val raised = 64L shl 20
        val caps =
            CrliteRuntime.FetchCaps(
                dev.revokt.RevoktLimits.MAX_FILTER_BYTES,
                dev.revokt.RevoktLimits.MAX_JSON_BYTES,
                dev.revokt.RevoktLimits.MAX_X5U_BYTES,
                dev.revokt.RevoktLimits.MAX_CHANGESET_RECORDS,
                maxCrxBytes = raised,
            )
        val sync =
            crlSetSyncOf(crlSetSource, crlFetcher, Dispatchers.Default, caps, JcaSignatureVerifier(), logger)(
                dev.revokt.engine.update
                    .SnapshotRef(emptySnapshot(false, false, 0, listOf(Dataset.CRLSET))),
                storage,
            )
        assertEquals(raised, sync.store.maxCrxBytes)
        assertEquals(SyncOutcome.INSTALLED, sync.syncOnce(ts).result.outcome)
        assertEquals(raised, crlFetcher.requests.single { it.url == CrlSetFixture.CRX_URL }.maxBodyBytes)
    }
}
