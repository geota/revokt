// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.engine.fetch.response
import dev.revokt.engine.verify.X5uChainFixture.Companion.millis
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
    fun `fixture (j) an install at t0, then a _since changeset with no changes at t1, ages from t0 then t1`() {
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
    fun `fixture (j) a 304 to the unconditional request is CHANGESET_FETCH and sourceTimestampMillis stays`() {
        val t0 = ts + hour
        installed(t0)
        preload.answer = { response(304) }
        val t1 = ts + day
        val run = preloadSync(preloadServer(), now = t1)
        run.assert(SyncFailure.CHANGESET_FETCH)
        assertEquals(t0, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
        assertEquals(t0, preloadUpdater(t1).datasetVerifiedPollAtMillis)
    }

    @Test
    fun `fixture (j) a changeset whose ts is below the live generation's is ROLLBACK_REFUSED, whatever its age`() {
        installed()
        val older = ts - day
        preload.ts = older
        pres = pres.map { Pre(it.id, it.body, older) }
        // A day later, the live generation's age is a day: the floor reads its signed <ts>, never the poll time.
        val run = preloadSync(preloadServer(), now = ts + day)
        run.assert(SyncFailure.ROLLBACK_REFUSED)
        assertEquals(Dataset.INTERMEDIATES, run.result.dataset)
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(ts + hour, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
    }

    @Test
    fun `fixture (j) a replayed older changeset whose x5u leaf has expired is CLOCK_SKEW`() {
        installed()
        val late = millis("2051-01-01T00:00:00Z")
        val run = preloadSync(preloadServer(), now = late)
        run.assert(SyncFailure.CLOCK_SKEW)
        assertEquals(ts + hour, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
        assertNull(preloadUpdater(late).datasetVerifiedPollAtMillis?.takeIf { it == late })
    }
}
