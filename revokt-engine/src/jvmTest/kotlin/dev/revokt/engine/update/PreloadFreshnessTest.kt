// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.verify.X5uChainFixture.Companion.millis
import okio.ByteString.Companion.decodeHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull

/**
 * Spec §7.4 "Freshness" and "Residual" (§10 residual 17), data-path fixture (j)'s freshness half: an `INTERMEDIATES`
 * generation is `LAST_VERIFIED_POLL`, aging from the last poll whose changeset verified, never from a 304; the rollback
 * floor, `UNCHANGED` and `_since` read its signed `<ts>`; and a replayed changeset is caught only once its x5u leaf
 * expires.
 */
internal class PreloadFreshnessTest : PreloadFixture() {
    private fun installed(now: Long = ts + hour): Server {
        bundle = bundleOf()
        val server = preloadServer()
        preloadSync(server, now = now).assert(SyncOutcome.INSTALLED)
        return server
    }

    @Test
    fun `data-path (j) an install at t0, then a _since changeset with no changes at t1, ages from t0 then t1`() {
        val t0 = ts + hour
        val first = installed(t0)
        val live = generation(Dataset.INTERMEDIATES)
        assertEquals(Freshness.LAST_VERIFIED_POLL, live.freshness)
        assertEquals(t0, live.sourceTimestampMillis)
        assertEquals(ts, live.signedTimestampMillis)
        assertFalse(live.fromSeed)
        assertEquals(t0, preloadUpdater(t0).datasetVerifiedPollAtMillis)

        val t1 = ts + day
        val second = preloadServer()
        preloadSync(second, now = t1).assert(SyncOutcome.UNCHANGED)
        assertEquals(t1, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
        assertEquals(ts, generation(Dataset.INTERMEDIATES).signedTimestampMillis)
        assertEquals(t1, preloadUpdater(t1).datasetVerifiedPollAtMillis)
        // The verified poll stamps its source's lastVerifiedAtMillis in the same write (B169).
        assertEquals(t1, preloadUpdater(t1).sources.getValue(source.sourceId).lastVerifiedAtMillis)
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(
            listOf("${preload.url}&_since=$ts"),
            second.fetcher.requests
                .map {
                    it.url
                }.filter { it.startsWith(preload.url) },
        )
        val intermediates = (first.fetcher.requests + second.fetcher.requests).filter { it.url.startsWith(preload.url) }
        assertEquals(2, intermediates.size)
        assertEquals(listOf(null, null), intermediates.map { it.headers["If-None-Match"] })
        // The served generation's preload set is kept as it is.
        assertEquals(3, preloadSet().certificates.size)
    }

    @Test
    fun `data-path (j) a 304 to the unconditional request is CHANGESET_FETCH and sourceTimestampMillis stays`() {
        val t0 = ts + hour
        installed(t0)
        preload.answer = { response(304) }
        val t1 = ts + day
        val run = preloadSync(preloadServer(), now = t1)
        run.assert(SyncStopReason.CHANGESET_FETCH)
        assertEquals(t0, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
        assertEquals(t0, preloadUpdater(t1).datasetVerifiedPollAtMillis)
    }

    @Test
    fun `data-path (j) a changeset whose ts is below the live generation's is ROLLBACK_REFUSED, whatever its age`() {
        installed()
        val older = ts - day
        preload.ts = older
        pres = pres.map { Pre(it.id, it.body, older) }
        // A day later, the live generation's age is a day: the floor reads its signed <ts>, never the poll time.
        val run = preloadSync(preloadServer(), now = ts + day)
        run.assert(SyncStopReason.ROLLBACK_REFUSED)
        assertEquals(Dataset.INTERMEDIATES, run.result.dataset)
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(ts + hour, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
    }

    @Test
    fun `data-path (j) a replayed older changeset whose x5u leaf has expired is CLOCK_SKEW`() {
        installed()
        preload.ts = ts - day
        pres = pres.map { Pre(it.id, it.body, ts - day) }
        val late = millis("2051-01-01T00:00:00Z")
        val run = preloadSync(preloadServer(), now = late)
        run.assert(SyncStopReason.CLOCK_SKEW)
        assertEquals(ts + hour, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
        assertNull(preloadUpdater(late).datasetVerifiedPollAtMillis?.takeIf { it == late })
    }

    /** A fresh start's store step over the stored state at [now]: the snapshot emptied, then the recovery chain. */
    private fun restart(now: Long) {
        snapshot.publish(
            GenerationSnapshot(
                snapshot.snapshot.generationEpoch + 1,
                mapOf(Dataset.INTERMEDIATES to DatasetGeneration(null, null, false, null, null, false, false)),
            ),
        )
        IntermediatesDatasetSync(
            client(preloadServer().fetcher, sources).forDataset(Dataset.INTERMEDIATES),
            intermediates,
            snapshot,
            logger,
        ).recover(now)
    }

    private fun next(at: Long) {
        preload.ts = at
        pres = pres + pre(pres.size + 1, at)
        bundle = bundleOf()
    }

    @Test
    fun `B169 an install whose updater json write was lost ages from its own signed ts at the next start`() {
        installed(ts + hour)
        val b = ts + day
        next(b)
        storage.failWrite =
            { if (it.endsWith("intermediates/all/updater.json")) IllegalStateException("write") else null }
        preloadSync(preloadServer(), now = b + hour).assert(SyncStopReason.STORE_FAILED)
        storage.failWrite = { null }
        // The pointer names B; updater.json is still A's, its poll time and cursor A's.
        assertEquals(ts + hour, preloadUpdater(b + hour).datasetVerifiedPollAtMillis)
        restart(b + 2 * hour)
        val served = generation(Dataset.INTERMEDIATES)
        assertEquals("$b", served.generationId)
        assertEquals(b, served.sourceTimestampMillis)
    }

    @Test
    fun `B169 an UNCHANGED of a fallback persists no poll time, so the newer live keeps its own at the next start`() {
        installed(ts + hour)
        val b = ts + day
        next(b)
        preloadSync(preloadServer(), now = b + hour).assert(SyncOutcome.INSTALLED)
        val newer = checkNotNull(preloadLive())
        // A start that served A: B's own blob was unreadable then.
        val key = intermediates.blobKey(pres.last().hash.decodeHex())
        val saved = checkNotNull(storage.inner.read(key))
        storage.inner.delete(key)
        restart(b + 2 * hour)
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        // The server serves A's <ts>: UNCHANGED, A's age in memory restarts, and nothing reaches updater.json.
        preload.ts = ts
        pres = pres.filter { it.lastModified == ts }
        val t2 = b + 3 * hour
        preloadSync(preloadServer(), now = t2).assert(SyncOutcome.UNCHANGED)
        assertEquals(t2, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
        assertEquals(b + hour, preloadUpdater(t2).datasetVerifiedPollAtMillis)
        assertEquals(newer, preloadLive())
        storage.inner.write(key, saved)
        restart(t2 + hour)
        assertEquals("$b", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(b + hour, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
    }

    @Test
    fun `B169 a stale pointer to a generation of one source never takes the poll another source wrote`() {
        installed(ts + hour)
        val a = checkNotNull(preloadLive())
        // Another source installs B: the dataset-wide poll time becomes its, and its own entry holds its cursor.
        val b = ts + day
        next(b)
        val mirror = sources.newBuilder().sourceId("mirror").build()
        preloadSync(preloadServer(), now = b + hour, remote = mirror).assert(SyncOutcome.INSTALLED)
        assertEquals(b + hour, preloadUpdater(b + hour).datasetVerifiedPollAtMillis)
        // A pointer restored from an older backup names A again, and the first source is configured again.
        intermediates.point(Pointer(a, null))
        restart(b + 2 * hour)
        val served = generation(Dataset.INTERMEDIATES)
        assertEquals("$ts", served.generationId)
        assertEquals(ts, served.sourceTimestampMillis, "the first source's cursor is A's, but the poll is the mirror's")
    }

    @Test
    fun `B169 an unpointed UNCHANGED that repairs a behind cursor leaves no poll to read for that generation`() {
        installed(ts + hour)
        val a = checkNotNull(preloadLive())
        val b = ts + day
        next(b)
        preloadSync(preloadServer(), now = b + hour).assert(SyncOutcome.INSTALLED)
        // An updater.json behind A (restored from an older copy), and a start that served A beside the newer B.
        val record = preloadUpdater(b + hour)
        val behind = record.sources.getValue(source.sourceId).copy(lastVerifiedLastModified = ts - 1)
        intermediates.writeUpdater(record.copy(sources = record.sources + (source.sourceId to behind)), b + hour)
        val key = intermediates.blobKey(pres.last().hash.decodeHex())
        val saved = checkNotNull(storage.inner.read(key))
        storage.inner.delete(key)
        restart(b + 2 * hour)
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        preload.ts = ts
        pres = pres.filter { it.lastModified == ts }
        val t3 = b + 3 * hour
        preloadSync(preloadServer(), now = t3).assert(SyncOutcome.UNCHANGED)
        // The cursor is repaired to A's <ts>, and the poll time stays B's: the two no longer describe one poll.
        val after = preloadUpdater(t3)
        assertEquals(ts, after.sources.getValue(source.sourceId).lastVerifiedLastModified)
        assertEquals(b + hour, after.datasetVerifiedPollAtMillis)
        storage.inner.write(key, saved)
        intermediates.point(Pointer(a, null))
        restart(t3 + hour)
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(ts, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
    }

    @Test
    fun `CRLite keeps its signed time after a verified UNCHANGED, and no poll time is written for it`() {
        val server = Server()
        sync(server).assert(SyncOutcome.INSTALLED)
        // The server ignores If-None-Match: the changeset since <ts> is served and verifies, UNCHANGED.
        server.overrides[server.sinceUrl(ts)] = { server.sinceResponse(ts) }
        sync(server, now = ts + day).assert(SyncOutcome.UNCHANGED)
        assertEquals(ts, live().sourceTimestampMillis)
        assertNull(live().signedTimestampMillis)
        assertNull(updater(ts + day).datasetVerifiedPollAtMillis)
        assertEquals(ts + hour, sourceRecord(ts + day).lastVerifiedAtMillis)
    }
}
