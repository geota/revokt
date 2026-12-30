// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.ChromeCrlSet
import dev.revokt.Dataset
import dev.revokt.FetchResponse
import dev.revokt.RevoktLimits
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.engine.fetch.ClientResult
import dev.revokt.engine.fetch.ScriptedFetcher
import dev.revokt.engine.fetch.assertFailed
import dev.revokt.engine.fetch.assertOk
import dev.revokt.engine.fetch.response
import dev.revokt.engine.seed.parse.TestZip
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.verify.crx.TestCrx
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * crlset.md "The update check", the requests half of `CrlSetSyncTest` (test-plan "M2 CRLSet rows"): the check's URL per
 * cohort and live version, how its answer is read (a `204`, a `302`'s `Location`, anything else), the CRX fetch's cap
 * and statuses, and the server's wait; then the source's sync ([CrlSetSync]): the `Sequence` floor, `UNCHANGED`, the
 * failure codes and `updater.json`.
 */
class CrlSetSyncTest {
    private val crx = "https://dl.google.com/release2/chrome_component/abc/crl-set.crx3"
    private val base = "https://clients2.google.com/service/update2/crx?response=redirect&x="

    private fun client(
        source: ChromeCrlSet = ChromeCrlSet.FULL,
        answer: (String) -> FetchResponse,
    ): Pair<CrlSetClient, ScriptedFetcher> {
        val fetcher = ScriptedFetcher { answer(it.url) }
        return crlSetClient(source, fetcher) to fetcher
    }

    private fun crlSetClient(
        source: ChromeCrlSet,
        fetcher: ScriptedFetcher,
        maxCrxBytes: Long = RevoktLimits.MAX_CRX_BYTES,
        io: CoroutineDispatcher = Dispatchers.Default,
    ): CrlSetClient = CrlSetClient(source, fetcher, io, maxCrxBytes)

    private fun redirect(vararg locations: String): FetchResponse =
        response(302, ByteArray(0), *locations.map { "Location" to it }.toTypedArray())

    @Test
    fun `the update check names the component, the live version and the cohort`() {
        val id = "id%3Dhfnkpimlhhgieaddgfemjhofmfblmnib"
        val full = crlSetClient(ChromeCrlSet.FULL, ScriptedFetcher { error("unused") })
        val low =
            crlSetClient(ChromeCrlSet.ANDROID_LOW_MEMORY, ScriptedFetcher { error("unused") })
        assertEquals("$base$id%26v%3D10968%26uc%26acceptformat%3Dcrx3&tag=force_full", full.updateCheckUrl("10968"))
        assertEquals("$base$id%26v%3D%26uc%26acceptformat%3Dcrx3&tag=force_full", full.updateCheckUrl(null))
        assertEquals("$base$id%26v%3D1.0.0.7%26uc%26acceptformat%3Dcrx3", low.updateCheckUrl("1.0.0.7"))
        assertEquals("$base$id%26v%3D%26uc%26acceptformat%3Dcrx3", low.updateCheckUrl(null))
        // The request carries the configured User-Agent and is what the fetcher is handed.
        val (client, fetcher) =
            client(
                ChromeCrlSet.FULL
                    .newBuilder()
                    .userAgent("ua/1")
                    .build(),
            ) { response(204) }
        client.updateCheck("10968").assertOk()
        assertEquals(full.updateCheckUrl("10968"), fetcher.requests.single().url)
        assertEquals(mapOf("User-Agent" to "ua/1"), fetcher.requests.single().headers)
    }

    @Test
    fun `a 204 is no update beside a live generation and UPDATE_CHECK without one`() {
        val (client, _) = client { response(204) }
        val ok = client.updateCheck("10968")
        assertNull(ok.assertOk())
        assertEquals(204, ok.httpStatus)
        client.updateCheck(null).assertFailed(SyncStopReason.UPDATE_CHECK, "no live version")
        client.updateCheck("").assertFailed(SyncStopReason.UPDATE_CHECK, "no live version")
    }

    @Test
    fun `a 302 names the CRX by its one Location`() {
        val (client, fetcher) = client { redirect(crx) }
        assertEquals(crx, client.updateCheck("1").assertOk())
        assertEquals(1, fetcher.requests.size)
        // An explicit :443 is dropped, as the x5u URL grammar re-serialises the URL; every default domain is allowed.
        for ((location, fetched) in listOf(
            "https://dl.google.com:443/a.crx3" to "https://dl.google.com/a.crx3",
            "https://edgedl.me.gvt1.com/edgedl/a.crx3" to "https://edgedl.me.gvt1.com/edgedl/a.crx3",
            "https://www.google.com/dl/a.crx3" to "https://www.google.com/dl/a.crx3",
        )) {
            assertEquals(fetched, client { redirect(location) }.first.updateCheck("1").assertOk(), location)
        }
    }

    @Test
    fun `a Location outside allowedDomains, with a query, http or a port not 443 is UPDATE_CHECK, nothing fetched`() {
        val refused =
            listOf(
                "http://dl.google.com/a.crx3",
                "https://dl.google.com:8443/a.crx3",
                "https://dl.google.com/a.crx3?x=1",
                "https://dl.google.com/a.crx3#f",
                "https://user@dl.google.com/a.crx3",
                "https://evil.example/a.crx3",
                "https://evilgoogle.com/a.crx3",
                "https://dl.google.com.evil.example/a.crx3",
                "https://192.0.2.1/a.crx3",
                "/relative.crx3",
                "",
            )
        for (location in refused) {
            val (client, fetcher) = client { redirect(location) }
            client.updateCheck("1").assertFailed(SyncStopReason.UPDATE_CHECK, "Location")
            assertEquals(1, fetcher.requests.size, location)
        }
        // Missing or doubled.
        client { redirect() }.first.updateCheck("1").assertFailed(SyncStopReason.UPDATE_CHECK, "0 Location")
        client { redirect(crx, crx) }.first.updateCheck("1").assertFailed(SyncStopReason.UPDATE_CHECK, "2 Location")
        // A mirror's domain is allowed only once configured.
        val mirror =
            ChromeCrlSet.FULL
                .newBuilder()
                .allowedDomains(setOf("mirror.example"))
                .build()
        val url = "https://crx.mirror.example/a.crx3"
        assertEquals(url, client(mirror) { redirect(url) }.first.updateCheck("1").assertOk())
        client(mirror) { redirect(crx) }.first.updateCheck("1").assertFailed(SyncStopReason.UPDATE_CHECK, "HOST")
    }

    @Test
    fun `any other answer to the check, a failed fetch included, is UPDATE_CHECK`() {
        for (status in listOf(200, 301, 303, 304, 307, 404, 500)) {
            val failed = client { response(status) }.first.updateCheck("1").assertFailed(SyncStopReason.UPDATE_CHECK)
            assertEquals(status, failed.httpStatus)
        }
        val boom = IllegalStateException("boom")
        val threw = client { throw boom }.first.updateCheck("1").assertFailed(SyncStopReason.UPDATE_CHECK, "threw")
        assertEquals(boom, threw.cause)
        // A body over the check's cap.
        val big = ByteArray((RevoktLimits.MAX_JSON_BYTES + 1).toInt())
        client {
            response(
                302,
                big,
                "Location" to crx,
            )
        }.first.updateCheck("1").assertFailed(SyncStopReason.UPDATE_CHECK, "cap")
    }

    @Test
    fun `the CRX fetch takes MAX_CRX_BYTES, and a 404, a throw or a body over it is CRX_FETCH`() {
        val bytes = byteArrayOf(1, 2, 3)
        val (client, fetcher) = client { response(200, bytes) }
        val ok = client.fetchCrx(crx)
        assertContentEquals(bytes, ok.assertOk().toByteArray())
        assertEquals(3L, (ok as ClientResult.Ok).bodyBytes)
        assertEquals(RevoktLimits.MAX_CRX_BYTES, fetcher.requests.single().maxBodyBytes)
        assertEquals(crx, fetcher.requests.single().url)
        assertEquals(
            404,
            client { response(404) }
                .first
                .fetchCrx(crx)
                .assertFailed(SyncStopReason.CRX_FETCH)
                .httpStatus,
        )
        client {
            throw IllegalStateException(
                "boom",
            )
        }.first.fetchCrx(crx).assertFailed(SyncStopReason.CRX_FETCH, "threw")
        val over = ByteArray((RevoktLimits.MAX_CRX_BYTES + 1).toInt())
        client { response(200, over) }.first.fetchCrx(crx).assertFailed(SyncStopReason.CRX_FETCH, "cap")
        // A raised cap takes the larger body.
        val raised = crlSetClient(ChromeCrlSet.FULL, ScriptedFetcher { response(200, over) }, over.size.toLong())
        assertEquals(over.size, raised.fetchCrx(crx).assertOk().size)
    }

    @Test
    fun `a Retry-After on the update check is honoured as on Remote Settings`() {
        val waited = client { response(204, ByteArray(0), "Retry-After" to "60") }.first.updateCheck("1")
        assertEquals(60_000L, waited.backoffMillis)
        val failed = client { response(503, ByteArray(0), "Backoff" to "120") }.first.updateCheck("1")
        assertEquals(120_000L, failed.assertFailed(SyncStopReason.UPDATE_CHECK).backoffMillis)
        val found =
            client {
                response(
                    302,
                    ByteArray(0),
                    "Location" to crx,
                    "retry-after" to "30",
                )
            }.first.updateCheck("1")
        assertEquals(30_000L, found.backoffMillis)
        val crxWait = client { response(200, byteArrayOf(1), "Backoff" to "90") }.first.fetchCrx(crx)
        assertEquals(90_000L, crxWait.backoffMillis)
        assertTrue(RevoktLimits.MAX_BACKOFF >= 90_000L)
    }

    @Test
    fun `sequence 100 live - 99 is ROLLBACK_REFUSED, 100 is UNCHANGED, 101 installs`() {
        val f = CrlSetFixture()
        f.serve(CrlSetFixture.crx(100))
        val first = f.sync()
        assertEquals(SyncOutcome.INSTALLED, first.result.outcome, "${first.result}")
        assertEquals(mapOf(Dataset.CRLSET to "100"), first.result.installed)
        assertEquals("chrome-crlset", first.result.sourceId)
        assertEquals(100L, f.updater()?.watermarkMillis)
        val stored = f.live()!!.name

        f.serve(CrlSetFixture.crx(99))
        val older = f.sync(CrlSetFixture.NOW + 1).result
        assertEquals(SyncStopReason.ROLLBACK_REFUSED, older.stopReason)
        assertEquals(Dataset.CRLSET, older.dataset)
        assertEquals("100", f.live()!!.generationId)

        // 100 with other bytes: UNCHANGED, the stored file kept.
        f.serve(CrlSetFixture.crx(100, notAfterSeconds = 1))
        val same = f.sync(CrlSetFixture.NOW + 2).result
        assertEquals(SyncOutcome.UNCHANGED, same.outcome, "$same")
        assertEquals(stored, f.live()!!.name)
        assertEquals(stored, (f.store.pointer() as StoreRead.Found).value.live)

        f.serve(CrlSetFixture.crx(101))
        val newer = f.sync(CrlSetFixture.NOW + 3)
        assertEquals(SyncOutcome.INSTALLED, newer.result.outcome)
        assertEquals("101", f.live()!!.generationId)
        assertEquals(101L, f.updater()?.watermarkMillis)
        assertEquals(
            101L,
            f
                .updater()
                ?.sources
                ?.get("chrome-crlset")
                ?.lastVerifiedLastModified,
        )
        assertEquals(newer.updater, f.updater())
    }

    @Test
    fun `with no generation loaded and a watermark of 100, 90 installs and the watermark is 90`() {
        val f = CrlSetFixture()
        f.store.writeUpdater(UpdaterRecord(watermarkMillis = 100), CrlSetFixture.NOW)
        f.sync.recover()
        f.serve(CrlSetFixture.crx(90))
        assertEquals(SyncOutcome.INSTALLED, f.sync().result.outcome)
        assertEquals(90L, f.updater()?.watermarkMillis)
        assertEquals("90", f.live()!!.generationId)
    }

    @Test
    fun `a swapped Location to an older signed CRX is ROLLBACK_REFUSED`() {
        val f = CrlSetFixture()
        f.serve(CrlSetFixture.crx(101))
        f.sync()
        val older = "https://dl.google.com/old/crl-set.crx3"
        f.serve(CrlSetFixture.crx(100), older)
        f.check = { response(302, ByteArray(0), "Location" to older) }
        assertEquals(SyncStopReason.ROLLBACK_REFUSED, f.sync(CrlSetFixture.NOW + 1).result.stopReason)
        assertEquals("101", f.live()!!.generationId)
    }

    @Test
    fun `the sync's update check sends the live generation's manifest version`() {
        val f = CrlSetFixture()
        f.serve(CrlSetFixture.crx(10968, version = "1.0.0.7"))
        f.sync()
        f.check = { response(204) }
        val unchanged = f.sync(CrlSetFixture.NOW + 1).result
        assertEquals(SyncOutcome.UNCHANGED, unchanged.outcome)
        assertEquals(204, unchanged.httpStatus)
        assertTrue("v%3D%26" in f.checks()[0], f.checks()[0])
        assertTrue("v%3D1.0.0.7%26" in f.checks()[1], f.checks()[1])
        // The 204 fetched no CRX.
        assertEquals(1, f.fetcher.requests.count { it.url == CrlSetFixture.CRX_URL })
        // And with none loaded, a 204 is UPDATE_CHECK.
        val fresh = CrlSetFixture().apply { check = { response(204) } }
        assertEquals(SyncStopReason.UPDATE_CHECK, fresh.sync().result.stopReason)
    }

    @Test
    fun `each failure code advances consecutiveFailures and installs nothing`() {
        val f = CrlSetFixture()
        val unsigned = TestCrx(TestCrlSet.archive(TestCrlSet().set("Sequence", "5").bytes()).bytes())
        unsigned.proofs[0].flip = true
        val noCrlSet =
            TestCrx(
                TestZip().apply { add(CrxArchive.MANIFEST, TestCrlSet.manifest(), TestZip.STORED) }.bytes(),
            ).bytes()
        val steps =
            listOf<Pair<SyncStopReason, () -> Unit>>(
                SyncStopReason.UPDATE_CHECK to { f.check = { response(500) } },
                SyncStopReason.CRX_FETCH to {
                    f.check = { response(302, ByteArray(0), "Location" to CrlSetFixture.CRX_URL) }
                    f.crxs.clear()
                },
                SyncStopReason.CRX_INVALID to { f.serve(unsigned.bytes()) },
                SyncStopReason.CRLSET_MALFORMED to { f.serve(noCrlSet) },
            )
        var now = CrlSetFixture.NOW
        for ((i, step) in steps.withIndex()) {
            val (failure, arrange) = step
            arrange()
            // Each sync waits out the backoff the one before wrote.
            now += 7L * 60 * 60 * 1_000
            val run = f.sync(now)
            assertEquals(failure, run.result.stopReason, "${run.result}")
            assertEquals(SyncOutcome.FAILED, run.result.outcome)
            assertEquals(Dataset.CRLSET, run.result.dataset)
            val source = f.updater()!!.sources.getValue("chrome-crlset")
            assertEquals(i + 1, source.consecutiveFailures, "$failure")
            assertEquals(null, source.lastVerifiedLastModified)
            assertEquals(null, f.updater()!!.watermarkMillis)
            assertNull(f.live())
            assertEquals(emptySet(), f.store.generationNames())
        }
    }

    @Test
    fun `a Retry-After on the sync's update check is written as the source's backoff, and honoured`() {
        val f = CrlSetFixture()
        f.check = { response(204, ByteArray(0), "Retry-After" to "60") }
        f.sync()
        assertEquals(
            CrlSetFixture.NOW + 60_000,
            f
                .updater()!!
                .sources
                .getValue("chrome-crlset")
                .backoffUntilMillis,
        )
        val skipped = f.sync(CrlSetFixture.NOW + 30_000).result
        assertEquals(SyncStopReason.BACKOFF, skipped.stopReason)
        assertEquals(1, f.checks().size)
    }

    @Test
    fun `a persisted watermark above the served Sequence floors the sync, whatever the sourceId`() {
        val f = CrlSetFixture()
        f.serve(CrlSetFixture.crx(100))
        f.sync()
        // An interrupted install of 105 left the watermark ahead of the served generation.
        f.store.writeUpdater(f.updater()!!.copy(watermarkMillis = 105), CrlSetFixture.NOW)
        f.serve(CrlSetFixture.crx(104))
        assertEquals(SyncStopReason.ROLLBACK_REFUSED, f.sync(CrlSetFixture.NOW + 1).result.stopReason)
        // A relabelled source over the same store reads the same dataset floor.
        val mirror =
            CrlSetFixture(
                f.storage,
                ChromeCrlSet.FULL
                    .newBuilder()
                    .sourceId("mirror")
                    .build(),
            )
        mirror.serve(CrlSetFixture.crx(104))
        assertEquals(SyncStopReason.ROLLBACK_REFUSED, mirror.sync(CrlSetFixture.NOW + 2).result.stopReason)
        // At the watermark it installs (Firefox's strict <).
        mirror.serve(CrlSetFixture.crx(105))
        assertEquals(SyncOutcome.INSTALLED, mirror.sync(CrlSetFixture.NOW + 3).result.outcome)
        assertEquals(setOf("chrome-crlset", "mirror"), mirror.updater()!!.sources.keys)
    }

    @Test
    fun `a store read that throws during the re-read is STORE_FAILED, a fatal one INTERNAL_ERROR, nothing fetched`() {
        for (key in listOf("crlset/full/current", "generation")) {
            val storage = FaultyStorage()
            val seeded = CrlSetFixture(storage)
            seeded.serve(CrlSetFixture.crx(100))
            seeded.sync()
            val name = (seeded.store.pointer() as StoreRead.Found).value.live
            val target = if (key == "generation") "crlset/full/generations/$name" else key
            val f = CrlSetFixture(storage)
            storage.readFails += target
            val ordinary = f.sync(CrlSetFixture.NOW + 1)
            assertEquals(SyncStopReason.STORE_FAILED, ordinary.result.stopReason, key)
            assertEquals(1, ordinary.storeFailures, key)
            assertTrue(f.sync.unresolved)
            storage.fault = { OutOfMemoryError("injected") }
            storage.readFails += target
            val fatal = f.sync(CrlSetFixture.NOW + 2)
            assertEquals(SyncStopReason.INTERNAL_ERROR, fatal.result.stopReason, key)
            assertTrue(f.sync.unresolved)
            assertTrue(f.fetcher.requests.isEmpty(), "nothing fetched while unresolved")
            assertNull(fatal.updater, "nothing written")
            // Once the reads succeed the store resolves and the sync runs.
            assertEquals(
                SyncOutcome.UNCHANGED,
                f
                    .apply { check = { response(204) } }
                    .sync(CrlSetFixture.NOW + 3)
                    .result.outcome,
            )
        }
    }

    @Test
    fun `failures the re-read counted before a fatal error are reported once`() {
        val storage = FaultyStorage()
        val seeded = CrlSetFixture(storage)
        seeded.serve(CrlSetFixture.crx(100))
        seeded.sync()
        seeded.serve(CrlSetFixture.crx(101))
        seeded.sync(CrlSetFixture.NOW + 1)
        val pointer = (seeded.store.pointer() as StoreRead.Found).value
        // live is malformed (one failure), then reading previous throws a fatal error.
        storage.inner.write("crlset/full/generations/${pointer.live}", ByteArray(5))
        storage.fault = { OutOfMemoryError("injected") }
        storage.readFails += "crlset/full/generations/${pointer.previous}"
        val f = CrlSetFixture(storage)
        val fatal = f.sync(CrlSetFixture.NOW + 2)
        assertEquals(SyncStopReason.INTERNAL_ERROR, fatal.result.stopReason)
        assertEquals(1, fatal.storeFailures, "the malformed live, counted before the fatal read; the fatal read is not")
        // The next re-read resolves on previous and counts the malformed live no second time.
        f.check = { response(204) }
        val next = f.sync(CrlSetFixture.NOW + 3)
        assertEquals(0, next.storeFailures, "${next.result}")
        assertEquals("100", f.live()!!.generationId)
    }

    @Test
    fun `only a successful attempt clears the recovery hold, never a success stamp that equals now`() {
        val storage = FaultyStorage()
        val seeded = CrlSetFixture(storage)
        seeded.serve(CrlSetFixture.crx(100))
        seeded.sync()
        seeded.serve(CrlSetFixture.crx(101))
        seeded.sync(CrlSetFixture.NOW + 1)
        val live = (seeded.store.pointer() as StoreRead.Found).value.live
        storage.inner.write("crlset/full/generations/$live", ByteArray(5))
        val at = CrlSetFixture.NOW + 8 * 3_600_000L
        // The stored success is stamped exactly now, as with a fixed clock.
        seeded.store.writeUpdater(seeded.updater()!!.copy(datasetLastSuccessAtMillis = at), at)
        val f = CrlSetFixture(storage)
        f.sync.recover()
        assertTrue(f.sync.servedNoLive, "recovery fell to previous")
        f.check = { response(500) }
        assertEquals(SyncStopReason.UPDATE_CHECK, f.sync(at).result.stopReason)
        assertEquals(at, f.updater()!!.datasetLastSuccessAtMillis)
        assertTrue(f.sync.servedNoLive, "a failed attempt keeps the hold whatever the stamp")
        // A successful one clears it.
        f.serve(CrlSetFixture.crx(100))
        f.check = { response(302, ByteArray(0), "Location" to CrlSetFixture.CRX_URL) }
        assertEquals(SyncOutcome.UNCHANGED, f.sync(at + 8 * 3_600_000L).result.outcome)
        assertFalse(f.sync.servedNoLive)
    }

    @Test
    fun `a new unresolved episode counts its re-reads from one again`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        repeat(3) {
            storage.readFails += "crlset/full/current"
            f.sync(CrlSetFixture.NOW + it)
        }
        assertEquals(3, f.sync.unresolvedReReads)
        f.serve(CrlSetFixture.crx(100))
        assertEquals(SyncOutcome.INSTALLED, f.sync(CrlSetFixture.NOW + 10).result.outcome)
        assertEquals(0, f.sync.unresolvedReReads)
        // A new episode: the store step throws again, then the first re-read stays unresolved.
        storage.readFails += "crlset/full/current"
        f.sync.recover()
        assertTrue(f.sync.unresolved)
        storage.readFails += "crlset/full/current"
        f.sync(CrlSetFixture.NOW + 11)
        assertEquals(1, f.sync.unresolvedReReads)
    }

    @Test
    fun `no request starts once close's signal is set, between the sync's check and the fetcher`() {
        // The signal flips at the n-th read: the client's admission check on the loader (2), or on the I/O thread just
        // before the fetcher is entered (3); the sync's own source-boundary check is the first read.
        for (admissionRead in listOf(2, 3)) {
            val f = CrlSetFixture()
            val reads =
                java.util.concurrent.atomic
                    .AtomicInteger()
            f.closed = { reads.incrementAndGet() >= admissionRead }
            f.serve(CrlSetFixture.crx(100))
            val run = f.sync()
            assertTrue(f.fetcher.requests.isEmpty(), "read $admissionRead: no request reached the fetcher")
            assertEquals(SyncStopReason.INTERNAL_ERROR, run.result.stopReason, "${run.result}")
            assertTrue(run.result.cause is dev.revokt.engine.update.InstallCancelled, "${run.result.cause}")
            assertNull(f.updater(), "nothing written")
        }
    }
}
