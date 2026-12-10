// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.ChromeCrlSet
import dev.revokt.FetchResponse
import dev.revokt.RevoktLimits
import dev.revokt.SyncFailure
import dev.revokt.engine.fetch.ClientResult
import dev.revokt.engine.fetch.ScriptedFetcher
import dev.revokt.engine.fetch.assertFailed
import dev.revokt.engine.fetch.assertOk
import dev.revokt.engine.fetch.response
import kotlinx.coroutines.Dispatchers
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * crlset.md "The update check", the requests half of `CrlSetSyncTest` (test-plan "M2 CRLSet rows"): the check's URL per
 * cohort and live version, how its answer is read (a `204`, a `302`'s `Location`, anything else), the CRX fetch's cap
 * and statuses, and the server's wait. The install, rollback and failure-count rows join with the sync loop (#532 part 2).
 */
class CrlSetSyncTest {
    private val crx = "https://dl.google.com/release2/chrome_component/abc/crl-set.crx3"
    private val base = "https://clients2.google.com/service/update2/crx?response=redirect&x="

    private fun client(
        source: ChromeCrlSet = ChromeCrlSet.FULL,
        answer: (String) -> FetchResponse,
    ): Pair<CrlSetClient, ScriptedFetcher> {
        val fetcher = ScriptedFetcher { answer(it.url) }
        return CrlSetClient(source, fetcher, Dispatchers.Default) to fetcher
    }

    private fun redirect(vararg locations: String): FetchResponse =
        response(302, ByteArray(0), *locations.map { "Location" to it }.toTypedArray())

    @Test
    fun `the update check names the component, the live version and the cohort`() {
        val id = "id%3Dhfnkpimlhhgieaddgfemjhofmfblmnib"
        val full = CrlSetClient(ChromeCrlSet.FULL, ScriptedFetcher { error("unused") }, Dispatchers.Default)
        val low =
            CrlSetClient(ChromeCrlSet.ANDROID_LOW_MEMORY, ScriptedFetcher { error("unused") }, Dispatchers.Default)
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
        client.updateCheck(null).assertFailed(SyncFailure.UPDATE_CHECK, "no live version")
        client.updateCheck("").assertFailed(SyncFailure.UPDATE_CHECK, "no live version")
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
            client.updateCheck("1").assertFailed(SyncFailure.UPDATE_CHECK, "Location")
            assertEquals(1, fetcher.requests.size, location)
        }
        // Missing or doubled.
        client { redirect() }.first.updateCheck("1").assertFailed(SyncFailure.UPDATE_CHECK, "0 Location")
        client { redirect(crx, crx) }.first.updateCheck("1").assertFailed(SyncFailure.UPDATE_CHECK, "2 Location")
        // A mirror's domain is allowed only once configured.
        val mirror =
            ChromeCrlSet.FULL
                .newBuilder()
                .allowedDomains(setOf("mirror.example"))
                .build()
        val url = "https://crx.mirror.example/a.crx3"
        assertEquals(url, client(mirror) { redirect(url) }.first.updateCheck("1").assertOk())
        client(mirror) { redirect(crx) }.first.updateCheck("1").assertFailed(SyncFailure.UPDATE_CHECK, "HOST")
    }

    @Test
    fun `any other answer to the check, a failed fetch included, is UPDATE_CHECK`() {
        for (status in listOf(200, 301, 303, 304, 307, 404, 500)) {
            val failed = client { response(status) }.first.updateCheck("1").assertFailed(SyncFailure.UPDATE_CHECK)
            assertEquals(status, failed.httpStatus)
        }
        val boom = IllegalStateException("boom")
        val threw = client { throw boom }.first.updateCheck("1").assertFailed(SyncFailure.UPDATE_CHECK, "threw")
        assertEquals(boom, threw.cause)
        // A body over the check's cap.
        val big = ByteArray((RevoktLimits.MAX_JSON_BYTES + 1).toInt())
        client {
            response(
                302,
                big,
                "Location" to crx,
            )
        }.first.updateCheck("1").assertFailed(SyncFailure.UPDATE_CHECK, "cap")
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
                .assertFailed(SyncFailure.CRX_FETCH)
                .httpStatus,
        )
        client { throw IllegalStateException("boom") }.first.fetchCrx(crx).assertFailed(SyncFailure.CRX_FETCH, "threw")
        val over = ByteArray((RevoktLimits.MAX_CRX_BYTES + 1).toInt())
        client { response(200, over) }.first.fetchCrx(crx).assertFailed(SyncFailure.CRX_FETCH, "cap")
        // A raised cap takes the larger body.
        val raised =
            CrlSetClient(
                ChromeCrlSet.FULL,
                ScriptedFetcher { response(200, over) },
                Dispatchers.Default,
                over.size.toLong(),
            )
        assertEquals(over.size, raised.fetchCrx(crx).assertOk().size)
    }

    @Test
    fun `a Retry-After on the update check is honoured as on Remote Settings`() {
        val waited = client { response(204, ByteArray(0), "Retry-After" to "60") }.first.updateCheck("1")
        assertEquals(60_000L, waited.backoffMillis)
        val failed = client { response(503, ByteArray(0), "Backoff" to "120") }.first.updateCheck("1")
        assertEquals(120_000L, failed.assertFailed(SyncFailure.UPDATE_CHECK).backoffMillis)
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
}
