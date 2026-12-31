// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevoktLimits
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.seed.parse.TestZip
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §7.4 "The dataset", "Records" and "Attachments", data-path fixture (i): the intermediates collection synced on its
 * own, its attachments from the bundle with no generation loaded and per record otherwise, each stored as the blob of its
 * signed hash, and the generation installed with its preload set. The corpus recording of Mozilla's 1,903-record
 * collection is not committed (adding it is an ask-first corpus entry), so a synthetic collection of the same size stands
 * in for it, three of its bodies with a space after the `BEGIN` line as three of Mozilla's have.
 */
internal class PreloadSyncTest : PreloadFixture() {
    @Test
    fun `data-path (i) with no generation loaded the bundle is fetched once and no attachment per record`() {
        val spaced = setOf(7, 900, 1_800)
        pres =
            (1..1_903).map { n ->
                if (n in spaced) {
                    val base = pre(n)
                    Pre(base.id, pemOf(certificate(n), begin = "-----BEGIN CERTIFICATE----- "), ts)
                } else {
                    pre(n)
                }
            }
        bundle = bundleOf()
        val server = preloadServer()
        val run = preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(mapOf(Dataset.INTERMEDIATES to "$ts"), run.result.installed)
        assertEquals(1, server.bundleFetches())
        assertEquals(emptyList(), server.attachmentFetches())
        val set = preloadSet()
        assertEquals(1_903, set.certificates.size)
        assertEquals(0, set.leftOut)
        assertEquals("$ts", set.generationId)
        assertContentEquals(certificate(7), set.certificates[6])
        assertEquals(1_903, set.keys.size)
        assertEquals(pres.map { it.hash }.toSet(), blobs())
    }

    @Test
    fun `data-path (i) a changed byte and a missing entry each trigger a fetch before install`() {
        val changed = pres[0].body.copyOf().also { it[it.size - 3] = 'A'.code.toByte() }
        bundle =
            bundleOf {
                entries.removeAll { it.name == pres[1].id }
                entries.replaceAll { if (it.name == pres[0].id) TestZip.Entry(pres[0].id, changed) else it }
            }
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(1, server.bundleFetches())
        assertEquals(listOf(pres[0], pres[1]).map { attachments + it.location }, server.attachmentFetches())
        assertEquals(3, preloadSet().certificates.size)
    }

    @Test
    fun `data-path (i) a bundle answering 404 has every attachment fetched per record`() {
        bundle = null
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(pres.map { attachments + it.location }, server.attachmentFetches())
        assertTrue(recording.messages.any { (level, m) -> level == LogLevel.WARN && "the bundle" in m })
    }

    @Test
    fun `data-path (i) a bundle over MAX_FILTER_BYTES has every attachment fetched per record`() {
        bundle = ByteArray((RevoktLimits.MAX_FILTER_BYTES + 1).toInt())
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(pres.map { attachments + it.location }, server.attachmentFetches())
    }

    @Test
    fun `data-path (i) a bundle that is not a zip has every attachment fetched per record`() {
        bundle = "not a zip".encodeToByteArray()
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(pres.map { attachments + it.location }, server.attachmentFetches())
        assertEquals(3, preloadSet().certificates.size)
    }

    @Test
    fun `data-path (i) the next sync fetches only three new attachments and no bundle`() {
        bundle = bundleOf()
        preloadSync(preloadServer()).assert(SyncOutcome.INSTALLED)
        val next = ts + day
        val added = (4..6).map { pre(it, next) }
        preload.ts = next
        pres = pres + added
        val server = preloadServer()
        val run = preloadSync(server, now = next + hour).assert(SyncOutcome.INSTALLED)
        assertEquals(mapOf(Dataset.INTERMEDIATES to "$next"), run.result.installed)
        assertEquals(0, server.bundleFetches())
        assertEquals(added.map { attachments + it.location }, server.attachmentFetches())
        assertEquals(6, preloadSet().certificates.size)
        // The changeset since the served <ts> was merged over the stored records.
        assertTrue(server.fetcher.requests.any { it.url == "${preload.url}&_since=$ts" })
    }

    @Test
    fun `data-path (i) an attachment 404 fails, the previous stays live, and the next sync fetches only the missing`() {
        bundle = bundleOf()
        preloadSync(preloadServer()).assert(SyncOutcome.INSTALLED)
        val first = preloadLive()
        val next = ts + day
        val added = (4..6).map { pre(it, next) }
        preload.ts = next
        pres = pres + added
        val server = preloadServer()
        server.overrides[attachments + added[1].location] = { response(404) }
        val failed = preloadSync(server, now = next + hour)
        failed.assert(SyncStopReason.ATTACHMENT_FETCH)
        assertEquals(Dataset.INTERMEDIATES, failed.result.dataset)
        assertEquals(first, preloadLive())
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(ts, preloadUpdater(next + hour).watermarkMillis)
        // The blob fetched before the failure is stored and reused.
        assertTrue(added[0].hash in blobs())

        val retry = preloadServer()
        preloadSync(retry, now = next + 2 * hour).assert(SyncOutcome.INSTALLED)
        assertEquals(listOf(added[1], added[2]).map { attachments + it.location }, retry.attachmentFetches())
        assertEquals("$next", generation(Dataset.INTERMEDIATES).generationId)
    }

    @Test
    fun `data-path (i) a body that does not match its signed hash is ATTACHMENT_MISMATCH`() {
        val wrong = pres[1].body.copyOf().also { it[it.size - 3] = 'A'.code.toByte() }
        replaced[pres[1].location] = wrong
        val server = preloadServer()
        preloadSync(server).assert(SyncStopReason.ATTACHMENT_MISMATCH)
        assertNull(preloadLive())
        assertNull(generation(Dataset.INTERMEDIATES).generationId)
        assertNull(preloadUpdater().watermarkMillis)
    }

    @Test
    fun `data-path (i) a size over MAX_X5U_BYTES is ATTACHMENT_OVER_CAP before fetching a body`() {
        val big = pres[2]
        pres = pres.dropLast(1) + Pre(big.id, big.body, ts, size = RevoktLimits.MAX_X5U_BYTES + 1)
        bundle = bundleOf()
        val server = preloadServer()
        preloadSync(server).assert(SyncStopReason.ATTACHMENT_OVER_CAP)
        assertEquals(emptyList(), server.attachmentRequests())
        assertTrue(blobs().isEmpty())
        assertNull(preloadLive())
    }

    @Test
    fun `a record declaring exactly MAX_X5U_BYTES is not over the cap, and its body is fetched and stored`() {
        val body = ByteArray(RevoktLimits.MAX_X5U_BYTES.toInt()) { 'A'.code.toByte() }
        pres = pres.dropLast(1) + Pre(pre(3).id, body, ts)
        val server = preloadServer()
        // Above half of MAX_X5U_BYTES: a CAP_NEAR_LIMIT warning (§4), and the sync goes on.
        preloadSync(server).assert(SyncOutcome.INSTALLED, WarningCode.CAP_NEAR_LIMIT)
        assertTrue(pres.last().hash in blobs())
        // A body with no certificate block is left out of the set.
        assertEquals(2, preloadSet().certificates.size)
    }

    @Test
    fun `data-path (i) a CRLite or OneCRL changeset on the intermediates URL is SCHEMA_REJECTED, advancing nothing`() {
        val oneCrlRecord =
            """{"id":"o1","last_modified":$ts,"issuerName":"MA==","serialNumber":"AQ=="}"""
        for ((i, records) in listOf(listOf(full.json(), delta.json()), listOf(oneCrlRecord)).withIndex()) {
            preload.records = records
            val server = preloadServer()
            // A day apart, past the failure backoff of the one before.
            preloadSync(server, now = ts + hour + i * day).assert(SyncStopReason.SCHEMA_REJECTED)
            assertEquals(emptyList(), server.attachmentRequests())
            assertNull(preloadLive())
            assertNull(preloadUpdater(ts + hour + i * day).watermarkMillis)
            assertNull(generation(Dataset.INTERMEDIATES).generationId)
        }
    }

    @Test
    fun `data-path (i) two certificates, none or invalid DER are omitted with one WARN on install`() {
        val notDer = certificate(12, outerAlgorithm = TestDer.seq(TestDer.oid("1.2.840.10045.4.3.3")))
        pres =
            listOf(
                pre(1),
                Pre(pre(10).id, pemOf(certificate(10), certificate(11)), ts),
                Pre(pre(11).id, "no block here\n".encodeToByteArray(), ts),
                Pre(pre(12).id, pemOf(notDer), ts),
            )
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        val set = preloadSet()
        assertEquals(1, set.certificates.size)
        assertEquals(3, set.leftOut)
        val warned = recording.messages.filter { (level, m) -> level == LogLevel.WARN && "left out" in m }
        assertEquals(1, warned.size, "$warned")
        assertTrue("3 of 4 records" in warned.single().second, warned.single().second)
    }

    @Test
    fun `data-path (oc1) only onecrl changed, CRLite makes one conditional request and intermediates none`() {
        snapshot.publish(
            GenerationSnapshot(
                0,
                listOf(Dataset.CRLITE, Dataset.ONECRL, Dataset.INTERMEDIATES).associateWith {
                    DatasetGeneration(null, null, false, null, null, false, false)
                },
            ),
        )
        bundle = bundleOf()
        val oneCrlRecord = """{"id":"o1","last_modified":$ts,"issuerName":"MA==","serialNumber":"AQ=="}"""
        oneCrl.records = listOf(oneCrlRecord)
        syncThree(preloadServer(), ts + hour).assert(SyncOutcome.INSTALLED)
        val next = ts + hour
        oneCrl.ts = next
        oneCrl.records =
            listOf(oneCrlRecord, """{"id":"o2","last_modified":$next,"issuerName":"MA==","serialNumber":"Ag=="}""")
        val server = preloadServer()
        val run = syncThree(server, next + hour)
        assertEquals(listOf(SyncOutcome.INSTALLED, null, null, setOf(Dataset.ONECRL)), run.result.summary())
        // Every request of the sync, in order: CRLite's 304 is followed by none of its own; the x5u is onecrl's.
        val requests = server.fetcher.requests
        assertEquals(
            listOf(
                monitor to null,
                server.sinceUrl(ts) to "\"$ts\"",
                "${oneCrl.url}&_since=$ts" to null,
                x5u to null,
                "${preload.url}&_since=$ts" to null,
            ),
            requests.map { it.url to it.headers["If-None-Match"] },
        )
        assertEquals("$next", generation(Dataset.ONECRL).generationId)
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
    }

    /** One sync of the source's three datasets by their own handlers. */
    private fun syncThree(
        server: Server,
        now: Long,
    ): SyncRun {
        oneCrl.serve(server)
        for (r in listOf(full, delta)) server.overrides[attachments + r.location] = { response(200, r.body) }
        val crlite = client(server.fetcher, sources)
        return RemoteSettingsSync(
            listOf(
                CrliteDatasetSync(crlite, store, UpdateFixtures.TestEngine(), snapshot, logger),
                OneCrlDatasetSync.of(crlite, storage, snapshot, logger),
                IntermediatesDatasetSync(crlite.forDataset(Dataset.INTERMEDIATES), intermediates, snapshot, logger),
            ),
            verifier,
            logger,
        ).syncOnce(now)
    }

    @Test
    fun `data-path (i) a derHash that is no hash of the certificate has no effect`() {
        bundle = bundleOf()
        preloadSync(preloadServer()).assert(SyncOutcome.INSTALLED)
        assertEquals(3, preloadSet().certificates.size)
        // Every record's derHash is "AAAA", no hash of anything.
        assertTrue(pres.all { "\"derHash\":\"AAAA\"" in it.json() })
    }

    @Test
    fun `the generation is stored under intermediates-all with its blobs, generation file, current and updater json`() {
        bundle = bundleOf()
        preloadSync(preloadServer()).assert(SyncOutcome.INSTALLED)
        val keys = storage.names().filter { it.startsWith("intermediates/") }
        assertTrue(keys.all { it.startsWith("intermediates/all/") }, "$keys")
        assertEquals(
            setOf("intermediates/all/current", "intermediates/all/updater.json"),
            keys
                .filterNot {
                    it.startsWith("intermediates/all/generations/") ||
                        it.startsWith("intermediates/all/blobs/")
                }.toSet(),
        )
        assertEquals(pres.map { it.hash }.toSet(), blobs())
        assertEquals(
            pres
                .map {
                    it.body
                        .toByteString()
                        .sha256()
                        .hex()
                }.toSet(),
            blobs(),
        )
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
    }
}
