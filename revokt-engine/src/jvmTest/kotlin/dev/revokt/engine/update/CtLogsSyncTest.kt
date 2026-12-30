// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.engine.ct.CtLogFixtures
import dev.revokt.engine.ct.CtLogList
import dev.revokt.engine.evaluate.dataStates
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.json
import dev.revokt.engine.fetch.ok
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.store.GenerationFileJson
import dev.revokt.engine.store.Generations
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * ct-logs.md, the Certificate Transparency log list of a Remote Settings source ([CtLogsDatasetSync]): synced last in
 * every sync, verified as §7.1 verifies any collection, refused whole on one bad record, stored under `ct-logs/all/`,
 * loaded at start, and aged from its own last verified poll.
 */
internal class CtLogsSyncTest : MultiDatasetFixture() {
    private val layout = CtLogsDatasetSync.layout(storage, RevoktLimits.MAX_JSON_BYTES)
    private val keyA = CtLogFixtures.spki()
    private val keyB = CtLogFixtures.spki()
    private val ctLogs = Collection("ct-logs", ts, listOf(log("a", keyA)))
    private val limit = 70 * day

    private fun log(
        id: String,
        spki: ByteArray,
        at: Long = ts,
        change: Map<String, String> = emptyMap(),
    ): String = CtLogFixtures.json(id, CtLogFixtures.members(spki) + change, at)

    private val empty = DatasetGeneration(null, null, false, null, null, false, false)

    init {
        initial()
    }

    private fun initial() {
        snapshot.publish(
            GenerationSnapshot(
                0,
                listOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES, Dataset.CT_LOGS).associateWith { empty },
            ),
        )
    }

    private fun serving(at: Long = ts): Server {
        val server = Server(ts = at)
        server.overrides[monitor] = {
            ok(
                listed(
                    "cert-revocations" to at,
                    "onecrl" to oneCrl.ts,
                    "intermediates" to preload.ts,
                    "ct-logs" to ctLogs.ts,
                ),
            )
        }
        for (c in listOf(oneCrl, preload, ctLogs)) c.serve(server)
        return server
    }

    /** One sync of all four datasets, handed over out of order, with the log list's real handler. */
    private fun sync(
        server: Server = serving(),
        now: Long = ts + hour,
    ): SyncRun {
        val crlite = client(server.fetcher, sources)
        return RemoteSettingsSync(
            listOf(
                CtLogsDatasetSync(crlite.forDataset(Dataset.CT_LOGS), layout, snapshot, logger),
                RecordsSync(crlite.forDataset(Dataset.INTERMEDIATES), preloadStore, Freshness.LAST_VERIFIED_POLL),
                RecordsSync(crlite.forDataset(Dataset.ONECRL), oneCrlStore, Freshness.LAST_VERIFIED_POLL),
                CrliteDatasetSync(crlite, store, UpdateFixtures.TestEngine(), snapshot, logger),
            ),
            verifier,
            logger,
        ).syncOnce(now)
    }

    private fun served(): DatasetGeneration = generation(Dataset.CT_LOGS)

    private fun list(): CtLogList = assertNotNull(served().ctLogs)

    private fun pointer(): Pointer = assertIs<StoreRead.Found<Pointer>>(layout.pointer()).value

    /** The start task's store step at [now] over a snapshot that holds nothing yet. */
    private fun restart(now: Long): DatasetGeneration {
        val restarted = SnapshotRef(GenerationSnapshot(0, mapOf(Dataset.CT_LOGS to empty.copy(pending = true))))
        val crlite = client(Server().fetcher, sources)
        CtLogsDatasetSync(crlite.forDataset(Dataset.CT_LOGS), layout, restarted, logger).recover(now)
        return restarted.snapshot.datasets.getValue(Dataset.CT_LOGS)
    }

    @Test
    fun `fixture (ct1) the list is synced last, in the one sync, and stored as its generation file alone`() {
        val server = serving()
        val run = sync(server)
        run.assert(SyncOutcome.INSTALLED)
        assertEquals(
            listOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES, Dataset.CT_LOGS),
            run.result.installed.keys
                .toList(),
        )
        val requests = server.fetcher.requests.map { it.url }
        assertEquals(1, requests.count { it == monitor })
        assertEquals(ctLogs.url, requests.last { "/changeset?" in it })
        val keys = storage.names().filter { it.startsWith("ct-logs/") }
        assertEquals(
            setOf("ct-logs/all/current", "ct-logs/all/updater.json", "ct-logs/all/generations/${pointer().live}"),
            keys.toSet(),
        )
        assertEquals("$ts", served().generationId)
        assertEquals(Freshness.LAST_VERIFIED_POLL, served().freshness)
        assertEquals(listOf(ts + hour, ts), listOf(served().sourceTimestampMillis, served().signedTimestampMillis))
        assertEquals(listOf("Operator A"), list().logs.values.map { it.operator })
    }

    @Test
    fun `fixture (ct1) a _since changeset adds, changes and removes logs, with no If-None-Match`() {
        ctLogs.records = listOf(log("a", keyA), log("b", keyB))
        sync().assert(SyncOutcome.INSTALLED)
        assertEquals(2, list().logs.size)
        val later = ts + hour
        val keyC = CtLogFixtures.spki()
        val whole = listOf(log("b", keyB, later, mapOf("crlite_enrolled" to "false")), log("c", keyC, later))
        ctLogs.ts = later
        ctLogs.records = whole
        ctLogs.answer = {
            ok(
                """{"changes":[${whole.joinToString(",")},{"id":"a","deleted":true,"last_modified":$later}],""" +
                    """"timestamp":$later,"metadata":{"signatures":""" +
                    """[{"x5u":"$x5u","signature":"${sign(whole, later)}","mode":"p384ecdsa"}]}}""",
            )
        }
        val server = serving()
        val run = sync(server, now = ts + 2 * hour)
        assertEquals(setOf(Dataset.CT_LOGS), run.result.installed.keys)
        val request =
            server.fetcher.requests
                .single { "/ct-logs/" in it.url }
        assertEquals("${ctLogs.url}&_since=$ts", request.url)
        assertNull(request.headers["If-None-Match"])
        assertEquals(listOf(keyC.toList()), list().logs.values.map { it.spki.toByteArray().toList() })
    }

    /** What a refused changeset leaves alone: the generation and its logs, the pointer, the watermark and the files. */
    private fun state(): List<Any?> =
        listOf(
            served().copy(ctLogs = null),
            list().logs.keys,
            pointer(),
            record(layout).watermarkMillis,
            layout.generationNames(),
        )

    /** [records] served as a newer `ct-logs`: refused for `CT_LOGS` alone, with the live list and its state unchanged. */
    private fun refused(
        what: String,
        records: List<String>,
        now: Long,
    ) {
        val before = state()
        val cursor = entry(layout).lastVerifiedLastModified
        ctLogs.ts = ts + hour
        ctLogs.records = records
        // Whole, so the records reach the schema whatever they are.
        ctLogs.answer = {
            ok(
                """{"changes":[${records.joinToString(",")}],"timestamp":${ctLogs.ts},"metadata":{"signatures":""" +
                    """[{"x5u":"$x5u","signature":"${sign(records, ctLogs.ts)}","mode":"p384ecdsa"}]}}""",
            )
        }
        oneCrl.ts += hour
        oneCrl.records = listOf(record("o1", oneCrl.ts))
        val run = sync(now = now)
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncStopReason.SCHEMA_REJECTED, Dataset.CT_LOGS, setOf(Dataset.ONECRL)),
            run.result.summary(),
            what,
        )
        assertEquals(before, state(), what)
        assertEquals(cursor, entry(layout).lastVerifiedLastModified, what)
    }

    @Test
    fun `fixture (ct3) a refused changeset leaves the live list, and the source's other datasets install`() {
        sync().assert(SyncOutcome.INSTALLED)
        // Each case keeps record a's id, so it changes the record the served generation holds.
        val cases =
            mapOf(
                "a missing field" to
                    listOf(CtLogFixtures.json("a", CtLogFixtures.members(keyA) - "operator", ts + hour)),
                "a wrong logID" to
                    listOf(log("a", keyA, ts + hour, mapOf("logID" to "\"${CtLogFixtures.b64(ByteArray(32))}\""))),
                "a logID twice" to listOf(log("a", keyA, ts + hour), log("b", keyA, ts + hour)),
                "a bad key beside a good one" to
                    listOf(log("a", keyA, ts + hour), log("b", keyB.copyOf(90), ts + hour)),
            )
        var now = ts + 2 * hour
        for ((what, records) in cases) {
            refused(what, records, now)
            now += day
        }
        assertEquals(1, list().logs.size)
    }

    @Test
    fun `fixture (ct3) a collection with no record is refused`() {
        ctLogs.records = emptyList()
        val run = sync()
        assertEquals(
            listOf(SyncStopReason.SCHEMA_REJECTED, Dataset.CT_LOGS),
            listOf(run.result.stopReason, run.result.dataset),
        )
        assertNull(served().generationId)
        assertTrue(layout.generationNames().isEmpty())
    }

    @Test
    fun `fixture (ct3) a sibling collection is refused`() {
        for (records in listOf(listOf(full.json()), listOf(record("o1", ts)))) {
            ctLogs.records = records
            val run = sync()
            assertEquals(
                listOf(SyncStopReason.SCHEMA_REJECTED, Dataset.CT_LOGS),
                listOf(run.result.stopReason, run.result.dataset),
            )
            assertNull(served().generationId)
            storage.names().forEach(storage::delete)
        }
    }

    @Test
    fun `fixture (ct3) an older changeset is ROLLBACK_REFUSED, whatever the age of the live list`() {
        sync().assert(SyncOutcome.INSTALLED)
        ctLogs.ts = ts - day
        ctLogs.records = listOf(log("b", keyB, ts - day))
        val run = sync(now = ts + limit)
        assertEquals(
            listOf(SyncOutcome.SKIPPED, SyncStopReason.ROLLBACK_REFUSED, Dataset.CT_LOGS, emptySet<Dataset>()),
            run.result.summary(),
        )
        assertEquals("$ts", served().generationId)
        assertEquals(ts + hour, served().sourceTimestampMillis, "a refused changeset renews nothing")
    }

    @Test
    fun `fixture (ct3) a source that does not list the collection fails for the list alone`() {
        val server = serving()
        server.overrides[monitor] = {
            ok(listed("cert-revocations" to ts, "onecrl" to oneCrl.ts, "intermediates" to preload.ts))
        }
        assertEquals(
            listOf(
                SyncOutcome.FAILED,
                SyncStopReason.CHANGESET_MALFORMED,
                Dataset.CT_LOGS,
                setOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES),
            ),
            sync(server).result.summary(),
        )
    }

    @Test
    fun `fixture (ct4) a verified poll with no change renews the list`() {
        sync().assert(SyncOutcome.INSTALLED)
        val installed = list().logs.keys
        val polled = ts + hour
        assertNull(snapshot.snapshot.usableCtLogs(polled + limit))
        sync(now = polled + limit).assert(SyncOutcome.UNCHANGED)
        assertEquals(polled + limit, served().sourceTimestampMillis)
        assertEquals(
            installed,
            snapshot.snapshot
                .usableCtLogs(polled + 2 * limit - 1)
                ?.logs
                ?.keys,
        )
    }

    @Test
    fun `fixture (ct4) a poll that fails for the list alone does not renew it`() {
        sync().assert(SyncOutcome.INSTALLED)
        val polled = ts + hour
        val later = ts + 40 * day
        // An unsigned 304 verifies nothing, and the other datasets' polls speak for themselves.
        ctLogs.answer = { response(304) }
        val run = sync(now = later)
        assertEquals(
            listOf(SyncStopReason.CHANGESET_FETCH, Dataset.CT_LOGS),
            listOf(run.result.stopReason, run.result.dataset),
        )
        assertEquals(later, generation(Dataset.ONECRL).sourceTimestampMillis)
        assertEquals(polled, served().sourceTimestampMillis)
        assertNotNull(snapshot.snapshot.usableCtLogs(polled + limit - 1))
        assertNull(snapshot.snapshot.usableCtLogs(polled + limit))
    }

    @Test
    fun `fixture (ct4) a restart loads the stored list with the age of its last verified poll`() {
        sync().assert(SyncOutcome.INSTALLED)
        val served = restart(ts + 2 * day)
        assertEquals("$ts", served.generationId)
        assertEquals(ts + hour, served.sourceTimestampMillis)
        assertEquals(list().logs.keys, assertNotNull(served.ctLogs).logs.keys)
        // A lost updater.json ages it from its signed <ts>.
        storage.delete("ct-logs/all/updater.json")
        assertEquals(ts, restart(ts + 2 * day).sourceTimestampMillis)
    }

    @Test
    fun `fixture (ct4) with no poll time a signed time ahead of the clock counts from the load`() {
        val now = ts - day
        sync(now = now).assert(SyncOutcome.INSTALLED)
        assertEquals(now, served().sourceTimestampMillis)
        assertEquals(now, restart(now + hour).sourceTimestampMillis, "the poll's own time")
        storage.delete("ct-logs/all/updater.json")
        val served = restart(now + hour)
        assertEquals(listOf(now + hour, ts), listOf(served.sourceTimestampMillis, served.signedTimestampMillis))
        assertEquals(ts, restart(ts + hour).sourceTimestampMillis, "never later than the signed time either")
    }

    @Test
    fun `fixture (ct3) a stored generation that breaks a rule does not load`() {
        fun stored(record: String): DatasetGeneration {
            val file =
                Generations.sync(
                    listOf(json(record)),
                    channel = null,
                    dataset = Dataset.CT_LOGS,
                    freshness = Freshness.LAST_VERIFIED_POLL,
                )
            layout.point(Pointer(layout.putGeneration(GenerationFileJson.write(file)), null))
            return restart(ts + day)
        }
        assertEquals(1, assertNotNull(stored(log("a", keyA)).ctLogs).logs.size, "the valid counterpart loads")
        val bad =
            listOf(
                CtLogFixtures.json("a", CtLogFixtures.members(keyA) - "key", ts),
                log("a", keyA, change = mapOf("logID" to "\"AA==\"")),
            )
        for (record in bad) assertNull(stored(record).generationId, record)
    }

    @Test
    fun `fixture (ct3) a tombstone with no string id in a whole collection is SCHEMA_REJECTED`() {
        // Left out of the signed payload (§7.1), it stops the merge: the collection verifies and reaches the schema.
        sync().assert(SyncOutcome.INSTALLED)
        val before = state()
        val later = ts + hour
        val fields = CtLogFixtures.members(keyB) + ("deleted" to "true") + ("last_modified" to "$later")
        val tombstone = fields.entries.joinToString(",", "{", "}") { (k, v) -> "\"$k\":$v" }
        ctLogs.ts = later
        ctLogs.records = listOf(log("a", keyA), tombstone)
        val run = sync(now = ts + 2 * hour)
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncStopReason.SCHEMA_REJECTED, Dataset.CT_LOGS, emptySet<Dataset>()),
            run.result.summary(),
        )
        assertEquals(before, state())
    }

    /**
     * The minutes after the first sync at which CRLite's changeset is requested, over one sync a minute for two hours,
     * while [failing] makes one dataset fail; the source counts as failing from the third failure.
     */
    private fun crlitePolls(
        dataset: Dataset,
        failing: () -> Unit,
    ): List<Int> {
        storage.names().forEach(storage::delete)
        initial()
        failing()
        val t0 = ts + hour
        val polls = ArrayList<Int>()
        for (minute in 0..120) {
            val now = t0 + minute * 60_000L
            val server = serving()
            val run = sync(server, now)
            if (server.fetcher.requests.any { "/cert-revocations/" in it.url }) {
                polls += minute
                assertEquals(listOf(SyncOutcome.FAILED, dataset), listOf(run.result.outcome, run.result.dataset))
            }
            val sourceFails = UpdaterTransitions.signedSourceFailing(record(store), source.sourceId, now, day)
            assertEquals(polls.size >= 3, sourceFails, "$dataset at $minute min")
        }
        assertEquals("$ts", generation(Dataset.CRLITE).generationId?.substringBefore('/'))
        return polls
    }

    @Test
    fun `fixture (ct3) CRLite is polled again after the list alone fails when it is after OneCRL alone fails`() {
        val good = ctLogs.records
        val list =
            crlitePolls(Dataset.CT_LOGS) {
                ctLogs.records = listOf(CtLogFixtures.json("a", CtLogFixtures.members(keyA) - "operator", ts))
            }
        val oneCrlAlone =
            crlitePolls(Dataset.ONECRL) {
                ctLogs.records = good
                oneCrl.records = listOf("""{"id":"o1","last_modified":$ts,"reject":true}""")
            }
        assertEquals(listOf(0, 15, 45, 105), list)
        assertEquals(oneCrlAlone, list)
    }

    @Test
    fun `fixture (ct1) a required CT_LOGS is NO_DATA until the list is installed`() {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(setOf(Dataset.CT_LOGS))
                .build()
                .form
        val before = dataStates(snapshot.snapshot, policy, ts).getValue(Dataset.CT_LOGS)
        assertEquals(setOf(Rule.NO_DATA), before.firedRules)
        sync().assert(SyncOutcome.INSTALLED)
        val after = dataStates(snapshot.snapshot, policy, ts + 2 * hour).getValue(Dataset.CT_LOGS)
        assertEquals(emptySet(), after.firedRules)
        assertEquals(listOf<Any?>("$ts", hour), listOf(after.generationId, after.ageMillis))
    }

    @Test
    fun `fixture (ct1) the handler syncs CT_LOGS only`() {
        val crlite = client(Server().fetcher, sources)
        assertFailsWith<IllegalArgumentException> {
            CtLogsDatasetSync(crlite.forDataset(Dataset.ONECRL), oneCrlStore, snapshot, logger)
        }
        assertEquals("ct-logs/all", CtLogsDatasetSync.of(crlite, storage, snapshot, logger).store.root)
    }
}
