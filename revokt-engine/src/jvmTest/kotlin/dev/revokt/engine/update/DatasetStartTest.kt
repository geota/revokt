// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.RevoktPolicy
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import java.io.IOException
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The start task's store step for the source's datasets other than `CRLITE` (spec §5.1 "one loader task", §6.5 crash
 * recovery, §7.1 "Datasets in one sync"): each one's pointer `live`, then `previous`, through its own Load callbacks
 * ([StoreLayout.places], [DatasetSync.serve]); a read that throws keeps that dataset from syncing until it resolves; and
 * every dataset is pending until the start task ends.
 */
internal class DatasetStartTest : MultiDatasetFixture() {
    private fun runtime(
        server: Server,
        oneCrlPlaces: (GenerationFile) -> Boolean = { true },
    ): CrliteRuntime {
        oneCrl.serve(server)
        preload.serve(server)
        return CrliteRuntime(
            seed = null,
            channel = CrliteChannel.COMPAT,
            crlite = true,
            fetchingSource = true,
            engine = UpdateFixtures.TestEngine(),
            verifier = verifier,
            policy = RevoktPolicy.DEFAULT,
            pinnedRootSpkis = pinned,
            storage = storage,
            logger = logger,
            client = client(server.fetcher, sources),
            random = Random(1),
            datasets = { client, active, snapshot ->
                listOf(
                    RecordsSync(
                        client.forDataset(Dataset.ONECRL),
                        StoreLayout(active, Dataset.ONECRL, null, places = oneCrlPlaces),
                        Freshness.RECORD_LAST_MODIFIED,
                        snapshot,
                    ),
                    RecordsSync(
                        client.forDataset(Dataset.INTERMEDIATES),
                        StoreLayout(active, Dataset.INTERMEDIATES, null),
                        Freshness.LAST_VERIFIED_POLL,
                        snapshot,
                    ),
                )
            },
        )
    }

    private fun CrliteRuntime.generation(dataset: Dataset): DatasetGeneration =
        assertNotNull(snapshot.snapshot.datasets[dataset])

    private fun failing(): Server = server().also { it.overrides[monitor] = { response(503) } }

    @Test
    fun `the source's other datasets are pending until the start task ends, then published with no generation`() {
        val runtime = runtime(failing())
        for (d in listOf(Dataset.ONECRL, Dataset.INTERMEDIATES)) assertTrue(runtime.generation(d).pending, "$d")
        runtime.startTask(loadSeed = false) { ts + hour }
        for (d in listOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES)) {
            assertEquals(null to false, runtime.generation(d).generationId to runtime.generation(d).pending, "$d")
        }
    }

    @Test
    fun `a restart serves each dataset's stored live, and its watermark refuses an older changeset`() {
        val t0 = ts + hour
        runtime(server()).startTask(loadSeed = false) { t0 }
        // A new process over the same store, with the feed down: each dataset is served from its own pointer.
        val restarted = runtime(failing())
        restarted.startTask(loadSeed = false) { ts + 5 * hour }
        assertEquals("$ts", restarted.generation(Dataset.ONECRL).generationId)
        val preloaded = restarted.generation(Dataset.INTERMEDIATES)
        assertEquals("$ts", preloaded.generationId)
        assertEquals(Freshness.LAST_VERIFIED_POLL, preloaded.freshness)
        assertEquals(t0, preloaded.sourceTimestampMillis, "aged from its last verified poll, not the restart")
        assertEquals(ts, preloaded.signedTimestamp)
        // A generation is loaded, so an older OneCRL changeset meets the floor instead of installing over it.
        oneCrl.ts = ts - hour
        oneCrl.records = listOf(record("o0", ts - hour))
        val older = runtime(server())
        older.startTask(loadSeed = false) { ts + 6 * hour }
        val result = older.syncStep(ts + 13 * hour).result
        assertEquals(SyncFailure.ROLLBACK_REFUSED to Dataset.ONECRL, result.failure to result.dataset)
        assertEquals("$ts", older.generation(Dataset.ONECRL).generationId)
    }

    @Test
    fun `a live that does not load falls back to the previous, and the failure is counted`() {
        runtime(server()).startTask(loadSeed = false) { ts + hour }
        oneCrl.ts = ts + hour
        oneCrl.records = listOf(record("o1", ts), record("o2", ts + hour))
        // An explicit sync: the start task's would wait for the due-time gate.
        runtime(server()).apply { startTask(loadSeed = false) { ts + 2 * hour } }.syncStep(ts + 2 * hour)
        // The dataset's own Load step 2 refuses the newer live: its previous is served.
        val restarted = runtime(failing()) { it.lastModified != ts + hour }
        restarted.startTask(loadSeed = false) { ts + 3 * hour }
        assertEquals("$ts", restarted.generation(Dataset.ONECRL).generationId)
        assertEquals(1L, restarted.counters.storeFailureCount)
        assertTrue(
            recording.messages.any {
                it.first == LogLevel.WARN &&
                    "onecrl/all: the stored generation" in it.second
            },
        )
    }

    @Test
    fun `a start-time read that throws keeps that dataset from syncing until a re-read resolves`() {
        runtime(server()).startTask(loadSeed = false) { ts + hour }
        storage.failRead = { name -> if (name == "onecrl/all/current") IOException("onecrl") else null }
        val server = server()
        val restarted = runtime(server)
        restarted.startTask(loadSeed = false) { ts + 2 * hour }
        val first = assertNotNull(restarted.syncStep(ts + 3 * hour).result)
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncFailure.STORE_FAILED, Dataset.ONECRL),
            listOf(first.outcome, first.failure, first.dataset),
        )
        assertTrue(server.fetcher.requests.none { it.url.startsWith(oneCrl.url) }, "nothing fetched for it")
        assertNull(restarted.generation(Dataset.ONECRL).generationId)
        assertEquals(0, entry(store).consecutiveFailures, "it leaves the source's count to the others")
        // The fault clears: the next sync re-reads first, serves the stored generation, and syncs it.
        storage.failRead = { null }
        val next = restarted.syncStep(ts + 10 * hour).result
        assertEquals(SyncOutcome.UNCHANGED, next.outcome, "$next")
        assertEquals("$ts", restarted.generation(Dataset.ONECRL).generationId)
    }

    @Test
    fun `resetState leaves every dataset with no generation and none unresolved`() {
        val runtime = runtime(server())
        runtime.startTask(loadSeed = false) { ts + hour }
        assertEquals("$ts", runtime.generation(Dataset.ONECRL).generationId)
        val end = runtime.reset { ts + 2 * hour }
        assertNull(end.failure)
        for (d in listOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES)) {
            assertNull(runtime.generation(d).generationId, "$d")
        }
        assertTrue(storage.names().none { it.startsWith("onecrl/") })
    }

    /** A dataset with only the generic Load callbacks: no evidence, so an `ONECRL` generation does not load. */
    private fun bare(
        dataset: Dataset = Dataset.ONECRL,
        layout: StoreLayout = StoreLayout(storage, dataset, null),
    ): DatasetSync =
        object : DatasetSync(client(server().fetcher, sources).forDataset(dataset), layout, snapshot, logger) {
            override val freshness: Freshness get() = Freshness.LAST_VERIFIED_POLL

            override fun attempt(
                now: Long,
                loaded: LoadedUpdater,
                shared: SourceSync,
            ): Attempt = error("not synced here")
        }

    @Test
    fun `an L1 or L2 dataset whose handler builds no path evidence serves nothing at start`() {
        runtime(server()).startTask(loadSeed = false) { ts + hour }
        val onecrl = bare()
        assertEquals(1, onecrl.recover(ts + 2 * hour), "the live, which does not load, counted")
        assertNull(snapshot.snapshot.datasets[Dataset.ONECRL]?.generationId)
        assertEquals(false, onecrl.unresolved)
    }

    @Test
    fun `an absent pointer serves nothing and counts nothing, a malformed one counts one`() {
        val preloaded = bare(Dataset.INTERMEDIATES)
        assertEquals(0, preloaded.recover(ts))
        storage.write("intermediates/all/current", "{".encodeToByteArray())
        assertEquals(1, preloaded.recover(ts))
        assertNull(snapshot.snapshot.datasets[Dataset.INTERMEDIATES]?.generationId)
        assertEquals(false, preloaded.unresolved)
    }

    @Test
    fun `a fatal error in the chain propagates, and a reset forgets an unresolved read`() {
        val preloaded = bare(Dataset.INTERMEDIATES)
        storage.failRead = { name -> if (name.endsWith("current")) IOException("current") else null }
        assertEquals(0, preloaded.recover(ts))
        assertTrue(preloaded.unresolved)
        preloaded.resolved()
        assertEquals(false, preloaded.unresolved)
        storage.failRead = { name -> if (name.endsWith("current")) OutOfMemoryError("current") else null }
        assertFailsWith<OutOfMemoryError> { preloaded.recover(ts) }
    }

    @Test
    fun `the default serve ages a LAST_VERIFIED_POLL file from its poll, else its ts, and gates a seed's STALE`() {
        runtime(server()).startTask(loadSeed = false) { ts + hour }
        val layout = StoreLayout(storage, Dataset.INTERMEDIATES, null)
        val name = assertNotNull((layout.pointer() as StoreRead.Found).value.live)
        val stored = (layout.stored(name) as StoreRead.Found).value
        val preloaded = bare(Dataset.INTERMEDIATES, layout)
        val polled = assertNotNull(preloaded.serve(stored, UpdaterRecord(datasetVerifiedPollAtMillis = ts + 9)))
        assertEquals(ts + 9 to ts, polled.sourceTimestampMillis to polled.signedTimestamp)
        val lost = assertNotNull(preloaded.serve(stored, null))
        assertEquals(ts, lost.sourceTimestampMillis, "no poll time: the signed <ts>, never fresher")
        assertTrue(lost.staleGateOpen)
        val f = stored.file
        val seeded =
            StoredGeneration(
                name,
                GenerationFile(
                    f.dataset,
                    null,
                    Freshness.SEED_SIGNED_TIME,
                    2,
                    f.signature,
                    f.signerLeafSha256,
                    f.records,
                    f.lastModified,
                ),
                emptyList(),
                emptyList(),
            )
        val closed =
            assertNotNull(
                preloaded.serve(
                    seeded,
                    UpdaterRecord(
                        seedInstalledAtMillis = ts,
                        datasetLastAttemptAtMillis =
                            ts - 1,
                    ),
                ),
            )
        assertEquals(true to false, closed.fromSeed to closed.staleGateOpen)
        val open =
            assertNotNull(
                preloaded.serve(seeded, UpdaterRecord(seedInstalledAtMillis = ts, datasetLastAttemptAtMillis = ts)),
            )
        assertTrue(open.staleGateOpen)
    }

    @Test
    fun `no source or no CRLite store builds no updater`() {
        val crlite = client(server().fetcher, sources)
        assertNull(
            RemoteSettingsSync.of(null, store, UpdateFixtures.TestEngine(), snapshot, verifier, logger) { emptyList() },
        )
        assertNull(
            RemoteSettingsSync.of(
                crlite,
                null,
                UpdateFixtures.TestEngine(),
                snapshot,
                verifier,
                logger,
            ) { emptyList() },
        )
        val sync =
            assertNotNull(
                RemoteSettingsSync.of(
                    crlite,
                    store,
                    UpdateFixtures.TestEngine(),
                    snapshot,
                    verifier,
                    logger,
                ) {
                    emptyList()
                },
            )
        assertEquals(emptyList(), sync.others)
        assertEquals(0, sync.recover(ts))
    }

    @Test
    fun `a source syncs each of its datasets once, only CRLITE, ONECRL and INTERMEDIATES, all of one source`() {
        val crlite = client(server().fetcher, sources)
        val engine = UpdateFixtures.TestEngine()

        fun crliteSync(c: RemoteSettingsClient = crlite) = CrliteDatasetSync(c, store, engine, snapshot, logger)
        assertFailsWith<IllegalArgumentException> { RemoteSettingsSync(emptyList(), verifier, logger) }
        assertFailsWith<IllegalArgumentException> {
            RemoteSettingsSync(
                listOf(crliteSync(), crliteSync()),
                verifier,
                logger,
            )
        }
        val denylist = sources.newBuilder().collection(Dataset.DENYLIST, "denylist").build()
        val other = client(server().fetcher, denylist)
        assertFailsWith<IllegalArgumentException> {
            RemoteSettingsSync(listOf(crliteSync(other), bareOf(other, Dataset.DENYLIST)), verifier, logger)
        }
        assertFailsWith<IllegalArgumentException> {
            RemoteSettingsSync(listOf(crliteSync(other), bare(Dataset.ONECRL)), verifier, logger)
        }
        assertFailsWith<IllegalArgumentException> { bareOf(client(server().fetcher, source), Dataset.ONECRL) }
    }

    private fun bareOf(
        c: RemoteSettingsClient,
        dataset: Dataset,
    ): DatasetSync =
        object : DatasetSync(c.forDataset(dataset), StoreLayout(storage, dataset, null), snapshot, logger) {
            override val freshness: Freshness get() = Freshness.RECORD_LAST_MODIFIED

            override fun attempt(
                now: Long,
                loaded: LoadedUpdater,
                shared: SourceSync,
            ): Attempt = error("not synced here")
        }
}
