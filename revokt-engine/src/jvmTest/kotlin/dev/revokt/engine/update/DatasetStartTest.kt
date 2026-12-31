// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.RevoktPolicy
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.SourceRecord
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
        preloadPlaces: (GenerationFile) -> Boolean = { true },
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
                        StoreLayout(active, Dataset.INTERMEDIATES, null, places = preloadPlaces),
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
        assertEquals(SyncStopReason.ROLLBACK_REFUSED to Dataset.ONECRL, result.stopReason to result.dataset)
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
        val restarted = runtime(failing(), oneCrlPlaces = { it.lastModified != ts + hour })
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
            listOf(SyncOutcome.FAILED, SyncStopReason.STORE_FAILED, Dataset.ONECRL),
            listOf(first.outcome, first.stopReason, first.dataset),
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
    fun `resetStoredData leaves every dataset with no generation and none unresolved`() {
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

            // INTERMEDIATES is published with a preload set: an empty one, these records carrying no attachment.
            override fun preload(stored: StoredGeneration): PreloadSet? =
                PreloadSet.build(stored.generationId, emptyList(), 0).takeIf { dataset == Dataset.INTERMEDIATES }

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
        // Swallowed by the start task's guard or the loop's catch, the next sync must still re-read first.
        assertTrue(preloaded.unresolved, "a fatal error leaves the read unresolved")
    }

    @Test
    fun `the default serve ages a LAST_VERIFIED_POLL file from its poll, else its ts, and gates a seed's STALE`() {
        runtime(server()).startTask(loadSeed = false) { ts + hour }
        val layout = StoreLayout(storage, Dataset.INTERMEDIATES, null)
        val name = assertNotNull((layout.pointer() as StoreRead.Found).value.live)
        val stored = (layout.stored(name) as StoreRead.Found).value
        val preloaded = bare(Dataset.INTERMEDIATES, layout)

        // The poll time is this generation's only while the configured source's cursor is its signed <ts> and that
        // source's lastVerifiedAtMillis is the poll time (B169).
        fun at(
            cursor: Long?,
            verifiedAt: Long? = ts + 9,
            source: String = sources.sourceId,
        ) = UpdaterRecord(
            datasetVerifiedPollAtMillis = ts + 9,
            sources =
                mapOf(
                    source to SourceRecord(lastVerifiedLastModified = cursor, lastVerifiedAtMillis = verifiedAt),
                ),
        )
        val polled = assertNotNull(preloaded.serve(stored, at(ts)))
        assertEquals(ts + 9 to ts, polled.sourceTimestampMillis to polled.signedTimestamp)
        for (other in listOf(
            at(null),
            at(ts - 1),
            at(ts + 1),
            at(ts, null),
            at(ts, ts + 8),
            at(ts, source = "other"),
        )) {
            assertEquals(ts, assertNotNull(preloaded.serve(stored, other)).sourceTimestampMillis, "$other")
        }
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

    /** Installs every dataset at `ts` (poll at `ts + 1 h`), then INTERMEDIATES and ONECRL at `ts + 1 h` (poll `ts + 2 h`). */
    private fun installTwice() {
        runtime(server()).startTask(loadSeed = false) { ts + hour }
        oneCrl.ts = ts + hour
        oneCrl.records = listOf(record("o1", ts), record("o2", ts + hour))
        preload.ts = ts + hour
        preload.records = listOf(record("i1", ts), record("i2", ts + hour))
        runtime(server()).apply { startTask(loadSeed = false) { ts + 2 * hour } }.syncStep(ts + 2 * hour)
        assertEquals(ts + 2 * hour, record(preloadStore).datasetVerifiedPollAtMillis)
    }

    @Test
    fun `a LAST_VERIFIED_POLL dataset served from its previous ages from that generation's signed ts`() {
        installTwice()
        // The newer live does not load: the previous is served, and the last poll verified the live, not it.
        val restarted = runtime(failing(), preloadPlaces = { it.lastModified != ts + hour })
        restarted.startTask(loadSeed = false) { ts + 3 * hour }
        val preloaded = restarted.generation(Dataset.INTERMEDIATES)
        assertEquals("$ts", preloaded.generationId)
        assertEquals(ts, preloaded.sourceTimestampMillis, "aged from its own <ts>, never the live's poll")
    }

    @Test
    fun `a Load callback that throws fails that candidate's load, and the previous is served`() {
        installTwice()
        val restarted =
            runtime(failing(), oneCrlPlaces = { check(it.lastModified != ts + hour) { "bad record" }.let { true } })
        restarted.startTask(loadSeed = false) { ts + 3 * hour }
        assertEquals("$ts", restarted.generation(Dataset.ONECRL).generationId)
        assertEquals(1L, restarted.counters.storeFailureCount)
        // Not a store read that threw: the dataset is resolved and its next sync runs.
        oneCrl.answer = null
        val next = restarted.syncStep(ts + 10 * hour).result
        assertTrue(next.dataset != Dataset.ONECRL || next.stopReason != SyncStopReason.STORE_FAILED, "$next")
    }

    @Test
    fun `a sync before any store step re-reads first, so an older changeset meets the floor`() {
        runtime(server()).startTask(loadSeed = false) { ts + hour }
        // Every source serves a changeset an hour older than what is stored, validly signed.
        oneCrl.ts = ts - hour
        oneCrl.records = listOf(record("o0", ts - hour))
        preload.ts = ts - hour
        preload.records = listOf(record("i0", ts - hour))
        val older =
            server { listed("cert-revocations" to ts - hour, "onecrl" to ts - hour, "intermediates" to ts - hour) }
        older.ts = ts - hour
        // A fresh runtime whose start task never ran (a fatal error in it, or a sync that came first).
        val fresh = runtime(older)
        val result = fresh.syncStep(ts + 2 * hour).result
        assertEquals(SyncStopReason.ROLLBACK_REFUSED to Dataset.CRLITE, result.stopReason to result.dataset, "$result")
        for (d in listOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES)) {
            assertTrue(
                fresh
                    .generation(d)
                    .generationId
                    .orEmpty()
                    .startsWith("$ts"),
                "$d",
            )
        }
        assertEquals(ts, record(oneCrlStore).watermarkMillis, "never lowered")
        assertEquals(ts, record(preloadStore).watermarkMillis, "never lowered")
    }

    @Test
    fun `the due-time gate reads every dataset's success and store step`() {
        val runtime = runtime(server())
        runtime.startTask(loadSeed = false) { ts + hour }
        runtime.syncStep(ts + hour)
        assertNotNull(runtime.skipUntilMillis(ts + 2 * hour), "every dataset succeeded an hour ago: skipped")
        // One dataset's success is older than the interval: s is the earliest, so the trigger is due.
        oneCrlStore.writeUpdater(record(oneCrlStore).copy(datasetLastSuccessAtMillis = ts - 9 * hour), ts)
        assertNull(runtime.skipUntilMillis(ts + 2 * hour))
        // A restart whose ONECRL chain served its previous keeps every trigger due until ONECRL succeeds.
        installTwice()
        val restarted = runtime(failing(), oneCrlPlaces = { it.lastModified != ts + hour })
        restarted.startTask(loadSeed = false) { ts + 3 * hour }
        assertNull(restarted.skipUntilMillis(ts + 3 * hour + 1))
    }

    @Test
    fun `a dataset's failed sync at the very time of its last success keeps every trigger due`() {
        installTwice()
        val at = ts + 3 * hour
        for (s in listOf(store, oneCrlStore, preloadStore)) {
            s.writeUpdater(record(s).copy(datasetLastSuccessAtMillis = at), at)
        }
        val restarted = runtime(failing(), oneCrlPlaces = { it.lastModified != ts + hour })
        // The start task's own first sync fails.
        restarted.startTask(loadSeed = false) { at }
        assertEquals(at, entry(oneCrlStore).lastAttemptAtMillis)
        assertEquals(1, entry(oneCrlStore).consecutiveFailures)
        assertNull(restarted.skipUntilMillis(at + hour), "ONECRL serves its previous")
    }

    @Test
    fun `a re-read counts a failed candidate once until the dataset resolves`() {
        installTwice()
        val layout = StoreLayout(storage, Dataset.INTERMEDIATES, null, places = { it.lastModified != ts + hour })
        val previous = assertNotNull((layout.pointer() as StoreRead.Found).value.previous)
        storage.failRead = { name -> if (name.endsWith(previous)) IOException("previous") else null }
        val preloaded = bare(Dataset.INTERMEDIATES, layout)
        assertEquals(1, preloaded.recover(ts + 3 * hour), "the live, refused")
        assertTrue(preloaded.unresolved, "the previous's read threw")
        assertEquals(0, preloaded.recover(ts + 4 * hour), "the live's failure is not counted again")
        storage.failRead = { null }
        assertEquals(0, preloaded.recover(ts + 5 * hour))
        assertEquals(false, preloaded.unresolved)
        assertEquals(1, preloaded.recover(ts + 6 * hour), "resolved: a new start counts it again")
    }

    @Test
    fun `a serve callback that throws on the live fails its load, and the previous is served`() {
        installTwice()
        val layout = StoreLayout(storage, Dataset.INTERMEDIATES, null)
        val throwing =
            object : DatasetSync(
                client(server().fetcher, sources).forDataset(Dataset.INTERMEDIATES),
                layout,
                snapshot,
                logger,
            ) {
                override val freshness: Freshness get() = Freshness.LAST_VERIFIED_POLL

                override fun serve(
                    stored: StoredGeneration,
                    updater: UpdaterRecord?,
                    live: Boolean,
                ): DatasetGeneration? {
                    check(stored.timestampMillis != ts + hour) { "the set does not build" }
                    return super.serve(stored, updater, live)
                }

                override fun preload(stored: StoredGeneration): PreloadSet =
                    PreloadSet.build(stored.generationId, emptyList(), 0)

                override fun attempt(
                    now: Long,
                    loaded: LoadedUpdater,
                    shared: SourceSync,
                ): Attempt = error("not synced here")
            }
        assertEquals(1, throwing.recover(ts + 3 * hour), "the live's failed load, counted")
        assertEquals(false, throwing.unresolved, "a callback's throw is no store read that threw")
        assertEquals("$ts", snapshot.snapshot.datasets[Dataset.INTERMEDIATES]?.generationId)
        assertTrue(throwing.servedNoLive)
    }

    @Test
    fun `B169 a LAST_VERIFIED_POLL OneCRL generation ages from its poll only while the configured source owns it`() {
        val empty = DatasetGeneration(null, null, false, null, null, false, false)
        snapshot.publish(GenerationSnapshot(0, mapOf(Dataset.ONECRL to empty)))
        val server = server()
        oneCrl.serve(server)
        val layout = StoreLayout(storage, Dataset.ONECRL, null)

        fun onecrl() =
            RecordsSync(
                client(server.fetcher, sources).forDataset(Dataset.ONECRL),
                layout,
                Freshness.LAST_VERIFIED_POLL,
            )
        val t0 = ts + hour
        RemoteSettingsSync(listOf(onecrl()), verifier, logger).syncOnce(t0).assert(SyncOutcome.INSTALLED)

        fun restart(): DatasetGeneration {
            snapshot.publish(
                GenerationSnapshot(snapshot.snapshot.generationEpoch + 1, mapOf(Dataset.ONECRL to empty)),
            )
            onecrl().recover(t0 + day)
            return assertNotNull(snapshot.snapshot.datasets[Dataset.ONECRL])
        }
        assertEquals(t0, restart().sourceTimestampMillis)
        // Another source's later poll: the dataset-wide time moves, the configured source's entry does not.
        val record = (layout.updater(t0) as StoreRead.Found).value.record
        val other = SourceRecord(lastVerifiedLastModified = ts, lastVerifiedAtMillis = t0 + 5 * hour)
        layout.writeUpdater(
            record.copy(datasetVerifiedPollAtMillis = t0 + 5 * hour, sources = record.sources + ("mirror" to other)),
            t0,
        )
        assertEquals(ts, restart().sourceTimestampMillis)
    }
}
