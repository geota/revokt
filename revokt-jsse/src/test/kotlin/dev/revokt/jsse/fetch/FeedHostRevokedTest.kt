// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse.fetch

import com.sun.net.httpserver.HttpExchange
import dev.revokt.CrliteChannel
import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.HttpFetcher
import dev.revokt.KotlinRevocationEngine
import dev.revokt.Outcome
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.jsse.JdkHttpFetcher
import dev.revokt.jsse.Revokt
import dev.revokt.jsse.TestSeed
import org.junit.jupiter.api.Timeout
import java.io.File
import java.net.URI
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §10 "No self-lockout" on the JVM (test-plan.md data-path (g) [0.3], the feed host's own chain revoked): the
 * feed is served from a loopback host presenting [TestPki.loopback], and once the stored generation revokes that leaf,
 * revokt's trust manager rejects the host as `REVOKED` while the next sync still fetches from it over the platform's
 * trust manager and succeeds. The data is the test seed's recorded Remote Settings exchange, signed under the suite's
 * own keys, which has one state, so a later sync from it ends `UNCHANGED`: the install over a generation that revokes
 * the feed host is revokt-engine's `FeedHostRevokedSyncTest`. The fetcher is `JdkHttpFetcher` over a context that
 * trusts the test CA alone, standing for the platform default; each request goes to the loopback host with its path
 * and query kept. The leaf is revoked by an engine that answers `REVOKED` for its serial while a generation is
 * active, so the walker, the data state and the policy run as they do for a filter hit.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class FeedHostRevokedTest {
    /** The Kotlin engine, except that [revoked]'s serial is `REVOKED` while a generation is active. */
    private class RevokingEngine(
        private val revoked: ByteArray,
        private val inner: RevocationEngine = KotlinRevocationEngine(),
    ) : RevocationEngine by inner {
        @Volatile private var live = false

        override fun activate(prepared: PreparedGeneration) {
            inner.activate(prepared)
            live = true
        }

        override fun clear() {
            live = false
            inner.clear()
        }

        override fun query(q: CrliteQuery): CrliteQueryResult =
            if (live && q.serial.contentEquals(revoked)) CrliteQueryResult.REVOKED else inner.query(q)
    }

    /** The recorded exchange's routes, by path: each answers its fixture body, whatever the query. */
    private fun handlers(): Map<String, (HttpExchange) -> Unit> {
        val fixture = File(checkNotNull(System.getProperty("revokt.seedFixture")), "routes.tsv")
        val recorded = TestSeed.FixtureFetcher()
        return fixture
            .readLines()
            .filter { it.isNotBlank() && !it.startsWith("#") }
            .map { it.substringBefore('\t') }
            .associate { url ->
                URI(url).rawPath to { exchange ->
                    val response =
                        recorded.fetch(
                            FetchRequest
                                .Builder()
                                .url(url)
                                .maxBodyBytes(Long.MAX_VALUE)
                                .build(),
                        )
                    respond(response.status, response.body)(exchange)
                }
            }
    }

    /** [fetcher], each request sent to [server] with its path and query kept. */
    private fun rerouted(
        server: LoopbackHttps,
        fetcher: HttpFetcher,
    ): HttpFetcher =
        HttpFetcher { request ->
            val url = URI(request.url)
            fetcher.fetch(
                FetchRequest
                    .Builder()
                    .url(server.url(url.rawPath + (url.rawQuery?.let { "?$it" } ?: "")))
                    .headers(request.headers)
                    .maxBodyBytes(request.maxBodyBytes)
                    .timeoutMillis(request.timeoutMillis)
                    .build(),
            )
        }

    @Test
    fun `data-path (g) the feed host's own chain revoked in the stored generation, a sync still fetches from it`() {
        val platform = TestPki.recordingTrustManager()
        val jdk = JdkHttpFetcher { TestPki.clientContext(platform).socketFactory }
        val leaf = TestPki.loopback.certificate
        LoopbackHttps(handlers = handlers()).use { server ->
            val revokt =
                Revokt
                    .builder()
                    .channel(CrliteChannel.COMPAT)
                    .seed(SeedSource.none())
                    .remoteSettings(TestSeed.remoteSettings)
                    .http(rerouted(server, jdk))
                    .enforcement(Enforcement.ENFORCE)
                    // No seed, so NO_DATA must not reject before the first sync (V NO_DATA_REJECTS_WITHOUT_LOCAL_DATA).
                    .policy(
                        RevoktPolicy.DEFAULT
                            .newBuilder()
                            .rule(Rule.NO_DATA, Outcome.ALLOW)
                            .build(),
                    ).revocationEngine(RevokingEngine(leaf.serialNumber.toByteArray()))
                    .build()
            revokt.use {
                revokt.start()
                // The start task's first sync installs the feed: the stored generation.
                revokt.readyFuture().get(30, TimeUnit.SECONDS)
                val installed = revokt.state.value.lastSync
                assertEquals(SyncOutcome.INSTALLED, installed?.outcome, "$installed")
                val generation =
                    revokt.state.value.dataStates[Dataset.CRLITE]
                        ?.generationId
                assertNotNull(generation)

                // That generation revokes the feed host's leaf: revokt's trust manager rejects the host.
                val rejected =
                    assertFailsWith<RevoktCertificateException> {
                        revokt.trustManager(platform).checkServerTrusted(arrayOf(leaf, TestPki.ca), "ECDHE_ECDSA")
                    }
                assertEquals(Rule.REVOKED, rejected.verdict?.rule, "$rejected")

                // The next sync fetches from that host anyway, over the platform's trust manager, and succeeds.
                val handshakes = platform.serverChecks.size
                val changesets = server.hits("/v1/buckets/security-state/collections/cert-revocations/changeset")
                val synced = revokt.syncBlocking()
                assertEquals(SyncOutcome.UNCHANGED, synced.outcome, "$synced")
                assertNull(synced.failure, "$synced")
                assertTrue(
                    platform.serverChecks.size > handshakes,
                    "the fetch handshook over the platform's trust manager",
                )
                assertTrue(
                    server.hits("/v1/buckets/security-state/collections/cert-revocations/changeset") > changesets,
                    "the changeset was fetched from the revoked host",
                )
                assertEquals(
                    generation,
                    revokt.state.value.dataStates[Dataset.CRLITE]
                        ?.generationId,
                )
            }
        }
    }
}
