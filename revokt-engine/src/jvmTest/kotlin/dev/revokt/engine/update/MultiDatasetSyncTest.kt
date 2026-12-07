// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.Freshness
import dev.revokt.RevoktLogger
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.engine.fetch.ChangesetVerification
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.json
import dev.revokt.engine.fetch.ok
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.GenerationFileJson
import dev.revokt.engine.store.SourceRecord
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.verify.ContentSignature
import dev.revokt.engine.verify.RawSignature
import dev.revokt.verify.JcaFixtures
import okio.ByteString.Companion.toByteString
import java.io.IOException
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §7.1 "Datasets in one sync" and the order and outcome half of data-path fixture (j): one sync reads
 * `monitor/changes` once and syncs `CRLITE`, `ONECRL` and `INTERMEDIATES` in that order, each on its own `updater.json`,
 * with one backoff and one `consecutiveFailures` for the source. `ONECRL` and `INTERMEDIATES` are synced here by a
 * test-only dataset ([RecordsSync]) that stores the verified records as a generation file under `<dataset>/all/`, with
 * no blob and no `index.bin`; their own handlers are #523 and #529.
 */
internal class MultiDatasetSyncTest : CrliteSyncFixture() {
    private val oneCrlStore = StoreLayout(storage, Dataset.ONECRL, null)
    private val preloadStore = StoreLayout(storage, Dataset.INTERMEDIATES, null)
    private val sources =
        source
            .newBuilder()
            .collection(Dataset.ONECRL, "onecrl")
            .collection(Dataset.INTERMEDIATES, "intermediates")
            .build()

    init {
        snapshot.publish(
            GenerationSnapshot(
                0,
                mapOf(
                    Dataset.CRLITE to DatasetGeneration(null, null, false, null, null, false, false),
                    Dataset.ONECRL to DatasetGeneration(null, null, false, null, null, false, false),
                    Dataset.INTERMEDIATES to DatasetGeneration(null, null, false, null, null, false, false),
                ),
                null,
            ),
        )
    }

    /**
     * A collection of the source besides CRLite: its records at [ts], signed by the fixture's leaf, served at
     * `<collection>/changeset`; `_since` a cursor serves the records modified after it, and `If-None-Match` at [ts] a 304.
     */
    private inner class Collection(
        val name: String,
        var ts: Long,
        var records: List<String>,
    ) {
        /** Answers the next changeset request of this collection, whatever it asks, when set. */
        var answer: ((FetchRequest) -> FetchResponse)? = null

        val url: String get() = "$base/buckets/security-state/collections/$name/changeset?_expected=$ts"

        fun serve(server: Server) {
            server.prefixed[url] = ::changeset
        }

        fun changeset(request: FetchRequest): FetchResponse {
            answer?.let { return it(request) }
            val since = request.url.substringAfter("&_since=", "").toLongOrNull()
            if (since != null && request.headers["If-None-Match"] == "\"$ts\"") return response(304)
            val changes =
                if (since == null) records else records.filter { lastModified(it) > since }
            return ok(
                """{"changes":[${changes.joinToString(",")}],"timestamp":$ts,"metadata":{"signatures":""" +
                    """[{"x5u":"$x5u","signature":"${sign(records, ts)}","mode":"p384ecdsa"}]}}""",
            )
        }
    }

    private fun lastModified(record: String): Long =
        checkNotNull((json(record)["last_modified"] as JsonInteger).toLongOrNull())

    private fun record(
        id: String,
        lastModified: Long,
    ): String = """{"id":"$id","last_modified":$lastModified}"""

    private fun sign(
        records: List<String>,
        ts: Long,
    ): String {
        val payload = checkNotNull(ContentSignature.recordsJson(records.map(::json), ts))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
            JcaFixtures.sign(
                "SHA384withECDSAinP1363Format",
                leafKey.private,
                "Content-Signature:\u0000".encodeToByteArray() + payload,
            ),
        )
    }

    private val oneCrl = Collection("onecrl", ts, listOf(record("o1", ts)))
    private val preload = Collection("intermediates", ts, listOf(record("i1", ts)))

    /** The scripted server with `monitor/changes` listing the three collections, each at its own `<ts>`. */
    private fun server(listing: () -> String = ::listing): Server {
        val server = Server()
        server.overrides[monitor] = { ok(listing()) }
        return server
    }

    private fun listing(): String =
        listed(
            "cert-revocations" to ts,
            "onecrl" to oneCrl.ts,
            "intermediates" to preload.ts,
        )

    private fun listed(vararg collections: Pair<String, Long>): String =
        collections.joinToString(",", """{"changes":[""", """],"timestamp":$ts}""") { (name, at) ->
            """{"id":"$name","bucket":"security-state","collection":"$name","last_modified":$at}"""
        }

    private fun syncAll(
        server: Server,
        now: Long = server.ts + hour,
        oneCrlFreshness: Freshness = Freshness.RECORD_LAST_MODIFIED,
    ): SyncRun {
        oneCrl.serve(server)
        preload.serve(server)
        val crlite = client(server.fetcher, sources)
        return RemoteSettingsSync(
            listOf(
                RecordsSync(crlite.forDataset(Dataset.INTERMEDIATES), preloadStore, Freshness.LAST_VERIFIED_POLL),
                CrliteDatasetSync(crlite, store, UpdateFixtures.TestEngine(), snapshot, logger),
                RecordsSync(crlite.forDataset(Dataset.ONECRL), oneCrlStore, oneCrlFreshness),
            ),
            verifier,
            logger,
        ).syncOnce(now)
    }

    private fun record(store: StoreLayout): UpdaterRecord =
        (store.updater(ts + hour) as? StoreRead.Found)?.value?.record ?: UpdaterRecord()

    private fun entry(store: StoreLayout): SourceRecord = record(store).sources.getValue(source.sourceId)

    private fun generation(dataset: Dataset): DatasetGeneration = snapshot.snapshot.datasets.getValue(dataset)

    private fun SyncResult.summary(): List<Any?> = listOf(outcome, failure, dataset, installed.keys)

    @Test
    fun `fixture (j) one sync reads monitor-changes once and syncs CRLITE, ONECRL, INTERMEDIATES in order`() {
        val server = server()
        val run = syncAll(server)
        assertEquals(
            listOf(SyncOutcome.INSTALLED, null, null, setOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES)),
            run.result.summary(),
        )
        val urls = server.fetcher.requests.map { it.url }
        assertEquals(1, urls.count { it == monitor })
        val changesets = urls.filter { "/changeset?_expected=" in it && it != monitor }
        assertEquals(listOf(server.changesetUrl, oneCrl.url, preload.url), changesets)
        // One x5u fetch for the three changesets, which share a signer (§7.1: one x5u result per URL per sync).
        assertEquals(1, urls.count { it == x5u })
        assertEquals(
            mapOf(Dataset.ONECRL to "$ts", Dataset.INTERMEDIATES to "$ts"),
            run.result.installed - Dataset.CRLITE,
        )
    }

    @Test
    fun `a dataset with no channel is stored under all, with generation files, current and updater json only`() {
        syncAll(server()).assert(SyncOutcome.INSTALLED)
        val keys = storage.names().filter { it.startsWith("onecrl/") }
        assertTrue(keys.isNotEmpty())
        assertTrue(keys.all { it.startsWith("onecrl/all/") }, "$keys")
        assertEquals(
            setOf("onecrl/all/current", "onecrl/all/updater.json"),
            keys.filterNot { it.startsWith("onecrl/all/generations/") }.toSet(),
        )
        assertEquals("$ts", generation(Dataset.ONECRL).generationId)
        val name = assertNotNull((oneCrlStore.pointer() as StoreRead.Found).value.live)
        val file = assertNotNull((oneCrlStore.readGeneration(name) as? StoreRead.Found)?.value)
        assertNull(file.channel)
        assertFalse("\"channel\"" in GenerationFileJson.write(file).decodeToString())
    }

    @Test
    fun `fixture (j) CRLite and OneCRL installed and intermediates failed is FAILED with dataset INTERMEDIATES`() {
        preload.records = listOf("""{"id":"i1","last_modified":$ts,"reject":true}""")
        val run = syncAll(server())
        assertEquals(
            listOf(
                SyncOutcome.FAILED,
                SyncFailure.SCHEMA_REJECTED,
                Dataset.INTERMEDIATES,
                setOf(Dataset.CRLITE, Dataset.ONECRL),
            ),
            run.result.summary(),
        )
        assertEquals(ts, record(store).watermarkMillis)
        assertEquals(ts, record(oneCrlStore).watermarkMillis)
        assertEquals(ts, entry(oneCrlStore).lastVerifiedLastModified)
        // The intermediates' updater.json: the attempt only, no watermark, cursor or lastVerified*.
        assertNull(record(preloadStore).watermarkMillis)
        assertNull(entry(preloadStore).lastVerifiedLastModified)
        assertNull(preloadStore.pointer().let { (it as? StoreRead.Found)?.value })
        // The source's one count: advanced in every dataset's file, with one backoff.
        for (s in listOf(store, oneCrlStore, preloadStore)) {
            assertEquals(1, entry(s).consecutiveFailures, s.root)
            assertEquals(ts + hour + 15 * 60_000, entry(s).backoffUntilMillis, s.root)
        }
    }

    @Test
    fun `fixture (j) OneCRL refused as a rollback and intermediates installed is SKIPPED with dataset ONECRL`() {
        syncAll(server()).assert(SyncOutcome.INSTALLED)
        // Two failures since, in one dataset's file: the source's count is 2.
        val failing = SourceRecord(consecutiveFailures = 2, lastAttemptAtMillis = ts)
        oneCrlStore.writeUpdater(
            record(oneCrlStore).let { it.copy(sources = it.sources + (source.sourceId to failing)) },
            ts,
        )
        oneCrl.ts = ts - hour
        oneCrl.records = listOf(record("o0", ts - hour))
        preload.ts = ts + hour
        preload.records = listOf(record("i1", ts), record("i2", ts + hour))
        val run = syncAll(server(), now = ts + 2 * hour)
        assertEquals(
            listOf(SyncOutcome.SKIPPED, SyncFailure.ROLLBACK_REFUSED, Dataset.ONECRL, setOf(Dataset.INTERMEDIATES)),
            run.result.summary(),
        )
        assertEquals("$ts", generation(Dataset.ONECRL).generationId)
        assertEquals("${ts + hour}", generation(Dataset.INTERMEDIATES).generationId)
        // ROLLBACK_REFUSED is not a feed failure, and with it the sync's outcome is SKIPPED: the count is kept (B156).
        assertEquals(2, entry(oneCrlStore).consecutiveFailures)
        assertEquals(2, entry(store).consecutiveFailures)
    }

    @Test
    fun `fixture (j) a sync under the source's backoff is SKIPPED whole with no dataset and no request`() {
        preload.records = listOf("""{"id":"i1","last_modified":$ts,"reject":true}""")
        syncAll(server())
        val server = server()
        val now = ts + hour + 60_000
        val run = syncAll(server, now = now)
        assertEquals(listOf(SyncOutcome.SKIPPED, SyncFailure.BACKOFF, null, emptySet<Dataset>()), run.result.summary())
        assertNull(run.result.httpStatus)
        assertTrue(server.fetcher.requests.isEmpty())
        for (s in listOf(store, oneCrlStore, preloadStore)) assertEquals(now, entry(s).lastAttemptAtMillis, s.root)
    }

    @Test
    fun `the source's backoff and count are the latest and highest any dataset's file holds`() {
        // Only the intermediates' file says the source is backing off: the whole sync waits for it.
        preloadStore.writeUpdater(
            UpdaterRecord(
                sources =
                    mapOf(source.sourceId to SourceRecord(backoffUntilMillis = ts + 2 * hour, consecutiveFailures = 2)),
            ),
            ts,
        )
        val server = server()
        syncAll(server).assert(SyncFailure.BACKOFF)
        assertTrue(server.fetcher.requests.isEmpty())
        assertEquals(ts + 2 * hour, entry(store).backoffUntilMillis)
        // After it, a failure counts the third: 15 min × 2² from the highest count.
        preload.records = listOf("""{"id":"i1","last_modified":$ts,"reject":true}""")
        val now = ts + 3 * hour
        syncAll(server(), now = now).assert(SyncFailure.SCHEMA_REJECTED)
        for (s in listOf(store, oneCrlStore, preloadStore)) {
            assertEquals(3, entry(s).consecutiveFailures, s.root)
            assertEquals(now + 60 * 60_000, entry(s).backoffUntilMillis, s.root)
        }
    }

    @Test
    fun `a listing that does not name a dataset's collection once fails that dataset alone`() {
        val run = syncAll(server { listed("cert-revocations" to ts, "intermediates" to ts, "intermediates" to ts) })
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncFailure.CHANGESET_MALFORMED, Dataset.ONECRL, setOf(Dataset.CRLITE)),
            run.result.summary(),
        )
        assertEquals(SyncFailure.CHANGESET_MALFORMED, run.result.failure)
        assertNull(generation(Dataset.INTERMEDIATES).generationId, "listed twice")
    }

    @Test
    fun `a failed monitor-changes poll fails every dataset, the first named`() {
        val server = server()
        server.overrides[monitor] = { response(503) }
        val run = syncAll(server)
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncFailure.CHANGESET_FETCH, Dataset.CRLITE, emptySet<Dataset>()),
            run.result.summary(),
        )
        assertEquals(503, run.result.httpStatus)
        assertEquals(1, server.fetcher.requests.size)
        for (s in listOf(store, oneCrlStore, preloadStore)) assertEquals(1, entry(s).consecutiveFailures, s.root)
    }

    @Test
    fun `a dataset whose updater json read throws fails alone, writes nothing, and leaves the count to the others`() {
        storage.failRead = { name -> if (name == "onecrl/all/updater.json") IOException("onecrl") else null }
        val run = syncAll(server())
        assertEquals(
            listOf(
                SyncOutcome.FAILED,
                SyncFailure.STORE_FAILED,
                Dataset.ONECRL,
                setOf(Dataset.CRLITE, Dataset.INTERMEDIATES),
            ),
            run.result.summary(),
        )
        assertEquals(1, run.storeFailures)
        assertNull(run.result.httpStatus, "the first FAILED dataset's status: it made no request")
        storage.failRead = { null }
        assertNull((oneCrlStore.updater(ts) as? StoreRead.Found), "nothing written")
        assertTrue(storage.names().none { it.startsWith("onecrl/") })
        assertEquals(0, entry(store).consecutiveFailures)
    }

    @Test
    fun `fixture (j) a LAST_VERIFIED_POLL dataset sends no If-None-Match and ages from its last verified poll`() {
        val t0 = ts + hour
        syncAll(server(), now = t0).assert(SyncOutcome.INSTALLED)
        val installed = generation(Dataset.INTERMEDIATES)
        assertEquals(Freshness.LAST_VERIFIED_POLL, installed.freshness)
        assertEquals(t0, installed.sourceTimestampMillis)
        assertEquals(t0, record(preloadStore).datasetVerifiedPollAtMillis)
        // A _since changeset with no changes at t1: UNCHANGED, verified, so the age restarts at t1.
        val t1 = t0 + 7 * hour
        val server = server()
        syncAll(server, now = t1).assert(SyncOutcome.UNCHANGED)
        val sinceRequest = server.fetcher.requests.single { it.url.startsWith("${preload.url}&_since=") }
        assertNull(sinceRequest.headers["If-None-Match"])
        assertEquals(t1, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
        assertEquals(ts, generation(Dataset.INTERMEDIATES).signedTimestamp)
        assertEquals(t1, record(preloadStore).datasetVerifiedPollAtMillis)
        // CRLite's conditional request is still sent with If-None-Match.
        assertNotNull(
            server.fetcher.requests
                .single {
                    it.url.startsWith("${server.changesetUrl}&_since=")
                }.headers["If-None-Match"],
        )
        // A 304 to the unconditional request verifies nothing: CHANGESET_FETCH, the age kept.
        val t2 = t1 + 7 * hour
        preload.answer = { response(304) }
        val again = syncAll(server(), now = t2)
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncFailure.CHANGESET_FETCH, Dataset.INTERMEDIATES),
            again.result.summary().take(3),
        )
        assertEquals(t1, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
        assertEquals(t1, record(preloadStore).datasetVerifiedPollAtMillis)
    }

    @Test
    fun `a LAST_VERIFIED_POLL changeset older than the live one is refused whatever its poll time`() {
        syncAll(server()).assert(SyncOutcome.INSTALLED)
        preload.ts = ts - hour
        preload.records = listOf(record("i0", ts - hour))
        val run = syncAll(server(), now = ts + 9 * hour)
        assertEquals(
            listOf(SyncOutcome.SKIPPED, SyncFailure.ROLLBACK_REFUSED, Dataset.INTERMEDIATES),
            run.result.summary().take(3),
        )
        assertEquals(ts + hour, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
    }

    @Test
    fun `only onecrl changed - CRLite is UNCHANGED from its 304 and the intermediates changeset is fetched`() {
        syncAll(server()).assert(SyncOutcome.INSTALLED)
        oneCrl.ts = ts + hour
        oneCrl.records = listOf(record("o1", ts), record("o2", ts + hour))
        val server = server()
        val run = syncAll(server, now = ts + 2 * hour)
        assertEquals(listOf(SyncOutcome.INSTALLED, null, null, setOf(Dataset.ONECRL)), run.result.summary())
        val requests = server.fetcher.requests
        val urls = requests.map { it.url }
        assertTrue(urls.none { it.startsWith(attachments) || it == "$base/" }, "$urls")
        val crlite = requests.single { it.url.startsWith(server.changesetUrl) }
        assertEquals("\"$ts\"", crlite.headers["If-None-Match"], "CRLite's request is conditional, answered 304")
        val since = requests.single { it.url.startsWith(preload.url) }
        assertTrue("&_since=$ts" in since.url)
        assertNull(since.headers["If-None-Match"])
    }

    /**
     * A dataset whose records carry no attachment, as `ONECRL` and `INTERMEDIATES` do in this test: its generation is
     * the verified records alone, `"<ts>"` its id; a record with `"reject": true` fails the schema.
     */
    private inner class RecordsSync(
        client: RemoteSettingsClient,
        store: StoreLayout,
        override val freshness: Freshness,
        logger: RevoktLogger = this@MultiDatasetSyncTest.logger,
    ) : DatasetSync(client, store, snapshot, logger) {
        override fun attempt(
            now: Long,
            loaded: LoadedUpdater,
            shared: SourceSync,
        ): Attempt = RecordsAttempt(now, loaded, shared)

        private inner class RecordsAttempt(
            now: Long,
            loaded: LoadedUpdater,
            shared: SourceSync,
        ) : Attempt(now, loaded, shared) {
            override fun checked(verified: ChangesetVerification.Verified): SyncResult {
                check(verified.records.none { it["boom"] != null }) { "boom" }
                if (verified.records.any { it["reject"] != null }) {
                    return end(
                        Ended(SyncFailure.SCHEMA_REJECTED, "rejected"),
                    )
                }
                val install =
                    when (val decision = decide(verified.timestamp)) {
                        is Decision.End -> return decision.result
                        is Decision.Install -> decision
                    }
                val ts = verified.timestamp
                val file =
                    GenerationFile(
                        dataset = dataset,
                        channel = null,
                        freshness = freshness,
                        seedFormat = null,
                        signature = checkNotNull(verified.entry.signature?.let(RawSignature::decode)).toByteString(),
                        signerLeafSha256 =
                            verified.path.links[0]
                                .der
                                .toByteString()
                                .sha256(),
                        records = checkNotNull(ContentSignature.payloadRecords(verified.records)),
                        lastModified = ts,
                    )
                val before = snapshot.servedFile(dataset)
                return installed(ts, install.noneLoaded, install.repair) { publication, updated ->
                    val name = store.putGeneration(GenerationFileJson.write(file))
                    val stored = (store.stored(name) as StoreRead.Found).value
                    val polled = freshness == Freshness.LAST_VERIFIED_POLL
                    val current = snapshot.snapshot
                    val published =
                        DatasetGeneration(
                            generationId = stored.generationId,
                            freshness = freshness,
                            fromSeed = false,
                            sourceTimestampMillis = if (polled) now else ts,
                            seedFormat = null,
                            pending = false,
                            staleGateOpen = true,
                            generationFile = name,
                            signedTimestampMillis = ts.takeIf { polled },
                            // An L1/L2 dataset's generation carries the evidence the path layer tests (onecrl.md §4).
                            pathEvidence = PathEvidence { _, _ -> emptyList() }.takeIf { dataset in PATH_LAYER_RULES },
                        )
                    snapshot.publish(
                        GenerationSnapshot(
                            current.generationEpoch + 1,
                            current.datasets + (dataset to published),
                            null,
                        ),
                    )
                    reflip(stored, store, snapshot, publication, updated, before)
                }
            }
        }
    }

    @Test
    fun `a throw that escapes the loop is FAILED with INTERNAL_ERROR, counted in each readable file, and returns`() {
        storage.failRead = { name -> if (name == "onecrl/all/updater.json") IOException("onecrl") else null }
        throwOn = { message -> OutOfMemoryError("logger").takeIf { "reading updater.json threw" in message } }
        val run = syncAll(server())
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncFailure.INTERNAL_ERROR, Dataset.CRLITE, emptySet<Dataset>()),
            run.result.summary(),
        )
        storage.failRead = { null }
        assertEquals(1, entry(store).consecutiveFailures)
        assertEquals(ts + hour + 15 * 60_000, entry(store).backoffUntilMillis)
        assertNull(oneCrlStore.updater(ts) as? StoreRead.Found, "its read threw: nothing written")
    }

    @Test
    fun `the first dataset failing never stops the later ones from installing`() {
        val server = server()
        server.overrides[server.changesetUrl] = { response(500) }
        val run = syncAll(server)
        assertEquals(
            listOf(
                SyncOutcome.FAILED,
                SyncFailure.CHANGESET_FETCH,
                Dataset.CRLITE,
                setOf(Dataset.ONECRL, Dataset.INTERMEDIATES),
            ),
            run.result.summary(),
        )
        assertEquals(500, run.result.httpStatus)
        assertEquals(ts, record(oneCrlStore).watermarkMillis)
    }

    @Test
    fun `a later dataset that throws keeps the earlier install`() {
        oneCrl.records = listOf("""{"id":"o1","last_modified":$ts,"boom":true}""")
        val run = syncAll(server())
        assertEquals(
            listOf(
                SyncOutcome.FAILED,
                SyncFailure.INTERNAL_ERROR,
                Dataset.ONECRL,
                setOf(Dataset.CRLITE, Dataset.INTERMEDIATES),
            ),
            run.result.summary(),
        )
        assertEquals(ts, record(store).watermarkMillis)
        assertNull(record(oneCrlStore).watermarkMillis)
        assertEquals(1, entry(oneCrlStore).consecutiveFailures)
    }

    @Test
    fun `a re-flip of a LAST_VERIFIED_POLL generation restarts its age`() {
        syncAll(server()).assert(SyncOutcome.INSTALLED)
        // The pointer stops naming the served generation: the next UNCHANGED re-flips it, a verified poll.
        storage.write("intermediates/all/current", "{".encodeToByteArray())
        val t1 = ts + 8 * hour
        syncAll(server(), now = t1).assert(SyncOutcome.UNCHANGED)
        assertNotNull((preloadStore.pointer() as? StoreRead.Found)?.value?.live)
        assertEquals(t1, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
        assertEquals(t1, record(preloadStore).datasetVerifiedPollAtMillis)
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
        val denied =
            RecordsSync(
                other.forDataset(Dataset.DENYLIST),
                StoreLayout(storage, Dataset.DENYLIST, null),
                Freshness.RECORD_LAST_MODIFIED,
            )
        assertFailsWith<IllegalArgumentException> {
            RemoteSettingsSync(
                listOf(crliteSync(other), denied),
                verifier,
                logger,
            )
        }
        val oneCrlSync = RecordsSync(crlite.forDataset(Dataset.ONECRL), oneCrlStore, Freshness.RECORD_LAST_MODIFIED)
        assertFailsWith<IllegalArgumentException> {
            RemoteSettingsSync(listOf(crliteSync(other), oneCrlSync), verifier, logger)
        }
        assertFailsWith<IllegalArgumentException> {
            RecordsSync(client(server().fetcher, source), oneCrlStore, Freshness.RECORD_LAST_MODIFIED)
        }
    }
}
