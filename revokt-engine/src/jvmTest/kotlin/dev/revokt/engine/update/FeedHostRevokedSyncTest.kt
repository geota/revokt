// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.GenerationFiles
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.SyncOutcome
import dev.revokt.engine.fetch.client
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import org.junit.jupiter.api.Timeout
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Spec §10 "No self-lockout", the updater's half (test-plan.md data-path (g) [0.3], the feed host's own chain revoked
 * in the stored generation): a stored generation that revokes the feed host's own TLS leaf does not stop the next
 * changeset from installing, because a sync never asks the engine for a verdict; the transport's trust is the
 * fetcher's, over the platform's trust manager (revokt-jsse's `FeedHostRevokedTest` runs that half over TLS).
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
internal class FeedHostRevokedSyncTest : CrliteDeltaFixture() {
    /** The feed host's leaf, by its issuer's SPKI hash and its serial: what the stored generation revokes. */
    private val feedHost =
        CrliteQuery
            .Builder()
            .issuerSpkiHash(ByteArray(32) { 0x5a })
            .serial(byteArrayOf(0x01, 0x23, 0x45))
            .build()

    /** [inner], answering `REVOKED` for [feedHost] in every generation, and counting every query. */
    private class Revoking(
        private val inner: TestEngine,
        private val feedHost: CrliteQuery,
    ) : RevocationEngine by inner {
        val queries = AtomicInteger()

        override fun prepare(generation: GenerationFiles): PreparedGeneration {
            val real = inner.prepare(generation)
            return object : PreparedGeneration by real {
                override fun query(q: CrliteQuery): CrliteQueryResult {
                    queries.incrementAndGet()
                    val issuer = q.issuerSpkiHash.contentEquals(feedHost.issuerSpkiHash)
                    val hit = issuer && q.serial.contentEquals(feedHost.serial)
                    return if (hit) CrliteQueryResult.REVOKED else real.query(q)
                }
            }
        }
    }

    private fun syncOver(
        server: Server,
        engine: RevocationEngine,
        now: Long,
    ): SyncRun =
        RemoteSettingsSync(
            listOf(CrliteDatasetSync(client(server.fetcher, source), store, engine, snapshot, logger)),
            verifier,
            logger,
        ).syncOnce(now)

    @Test
    fun `data-path (g) the feed host's own chain revoked in the stored generation, the next changeset installs`() {
        val engine = Revoking(TestEngine(), feedHost)
        val server = Server()
        syncOver(server, engine, ts + hour).assert(SyncOutcome.INSTALLED)
        val first = "$ts/${delta.id}"
        assertEquals(first, live().generationId)
        // The stored generation revokes the feed host.
        assertEquals(CrliteQueryResult.REVOKED, live().crlite?.prepared?.query(feedHost))
        val asked = engine.queries.get()

        next(server, listOf(full, delta2), listOf(tombstone))
        val run = syncOver(server, engine, ts2 + hour).assert(SyncOutcome.INSTALLED)
        val second = "$ts2/${delta2.id}"
        assertEquals(mapOf(Dataset.CRLITE to second), run.result.installed)
        assertEquals(second, live().generationId)
        assertEquals(asked, engine.queries.get(), "the sync asked the engine for no verdict")
    }
}
