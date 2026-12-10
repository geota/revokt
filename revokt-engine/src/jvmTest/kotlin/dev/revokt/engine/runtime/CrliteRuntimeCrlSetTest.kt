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
    private val crlFetcher =
        ScriptedFetcher { request ->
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
    ): CrliteRuntime =
        CrliteRuntime(
            seed = seed,
            channel = CrliteChannel.COMPAT.takeIf { seed != null || server != null },
            crlite = seed != null || server != null,
            fetchingSource = server != null,
            engine = TestEngine(),
            verifier = verifier,
            policy = RevoktPolicy.DEFAULT,
            pinnedRootSpkis = pinned,
            storage = storage,
            logger = logger,
            client = server?.let { client(it.fetcher, source) },
            random = Random(7),
            crlSet = crlSet(),
        )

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
}
