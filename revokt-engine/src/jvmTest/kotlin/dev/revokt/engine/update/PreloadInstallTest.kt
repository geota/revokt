// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.MozillaRemoteSettings
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import okio.ByteString.Companion.decodeHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §7.4 "The generation" and store.md's install order for `INTERMEDIATES`, its failure arms (spec §6.5: a failed
 * install deletes nothing, publishes nothing before its checks pass, and is retried or re-flipped by the next sync), and
 * the handler's wiring: the attachment base it shares, blobs shared by two records, and a stored blob that rotted.
 */
internal class PreloadInstallTest : PreloadFixture() {
    @Test
    fun `the handler is made over intermediates-all, and refuses another dataset's layout`() {
        val fetcher = preloadServer().fetcher
        val made = assertNotNull(IntermediatesDatasetSync.of(client(fetcher, sources), storage, snapshot, logger))
        assertEquals("intermediates/all", made.store.root)
        assertEquals("intermediates", MozillaRemoteSettings.DEFAULT.collection(Dataset.INTERMEDIATES))
        assertFailsWith<IllegalArgumentException> {
            IntermediatesDatasetSync(
                client(fetcher, sources).forDataset(Dataset.INTERMEDIATES),
                StoreLayout(storage, Dataset.ONECRL, null),
                snapshot,
                logger,
            )
        }
    }

    @Test
    fun `an attachment base that fails skips the bundle and fails the sync with ATTACHMENT_BASE`() {
        bundle = bundleOf()
        val server = preloadServer()
        server.overrides["$base/"] = { response(500) }
        preloadSync(server).assert(SyncFailure.ATTACHMENT_BASE)
        assertEquals(0, server.bundleFetches())
        assertEquals(emptyList(), server.attachmentFetches())
        assertTrue(recording.messages.any { (level, m) -> level == LogLevel.WARN && "no attachment base" in m })
        assertNull(preloadLive())
    }

    @Test
    fun `two records naming one attachment share one blob, stored once`() {
        val shared = pre(1)
        pres = listOf(shared, Pre(pre(2).id, shared.body, ts), pre(3))
        bundle = bundleOf()
        preloadSync(preloadServer()).assert(SyncOutcome.INSTALLED)
        assertEquals(setOf(shared.hash, pre(3).hash), blobs())
        assertEquals(3, preloadSet().certificates.size)
        assertEquals(2, preloadSet().keys.size)
    }

    @Test
    fun `a stored blob that does not re-hash is rewritten with the verified bytes and counted`() {
        storage.inner.write(intermediates.blobKey(pres[0].hash.decodeHex()), "rotted".encodeToByteArray())
        val run = preloadSync(preloadServer())
        run.assert(SyncOutcome.INSTALLED)
        assertEquals(1, run.storeFailures)
        assertTrue(intermediates.readBlob(pres[0].hash.decodeHex()).contentEquals(pres[0].body))
    }

    @Test
    fun `a generation file write that throws is STORE_FAILED, and an OutOfMemoryError there INTERNAL_ERROR`() {
        storage.failWrite = { if ("/generations/" in it) IllegalStateException("write") else null }
        preloadSync(preloadServer()).assert(SyncFailure.STORE_FAILED)
        assertNull(preloadLive())
        assertNull(generation(Dataset.INTERMEDIATES).generationId)
        storage.failWrite = { if ("/generations/" in it) OutOfMemoryError("test") else null }
        val run = preloadSync(preloadServer(), now = ts + day)
        run.assert(SyncFailure.INTERNAL_ERROR)
        assertIs<OutOfMemoryError>(run.result.cause)
        assertNull(generation(Dataset.INTERMEDIATES).generationId)
        // Nothing was deleted: the blobs stay for the next attempt.
        assertEquals(pres.map { it.hash }.toSet(), blobs())
    }

    @Test
    fun `a generation file over the cap is never written, and the sync is STORE_FAILED`() {
        pres = (1..300).map { pre(it) }
        val small = IntermediatesDatasetSync.layout(storage, 1_000, 8_192)
        preloadSync(preloadServer(), store = small).assert(SyncFailure.STORE_FAILED)
        assertTrue(small.generationNames().isEmpty())
        assertTrue(recording.messages.any { (level, m) -> level == LogLevel.WARN && "raise maxJsonBytes" in m })
    }

    @Test
    fun `a flip that fails after the publish is STORE_FAILED, and the next sync re-flips, UNCHANGED`() {
        bundle = bundleOf()
        storage.failWrite = { if (it.endsWith("intermediates/all/current")) IllegalStateException("flip") else null }
        preloadSync(preloadServer()).assert(SyncFailure.STORE_FAILED)
        // The snapshot holds the generation and its set; the pointer does not name it.
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(3, preloadSet().certificates.size)
        assertNull(preloadLive())
        storage.failWrite = { null }
        val server = preloadServer()
        preloadSync(server, now = ts + day).assert(SyncOutcome.UNCHANGED)
        assertNotNull(preloadLive())
        assertEquals(emptyList(), server.attachmentFetches())
        assertEquals(ts, preloadUpdater(ts + day).watermarkMillis)
        val stored = (intermediates.stored(checkNotNull(preloadLive())) as StoreRead.Found).value
        assertEquals(generation(Dataset.INTERMEDIATES).generationFile, stored.name)
    }
}
