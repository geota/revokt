// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.MozillaRemoteSettings
import dev.revokt.RevoktLimits
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.ok
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import okio.ByteString.Companion.decodeHex
import java.io.IOException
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

    /** The generation file a sync of the fixture's collection stores, read back; its pointer and snapshot reset. */
    private fun storedFile(): GenerationFile {
        preloadSync(preloadServer()).assert(SyncOutcome.INSTALLED)
        val name = checkNotNull(preloadLive())
        return (intermediates.readGeneration(name) as StoreRead.Found).value
    }

    private fun publication() =
        Publication(fromSeed = false, seedFormat = null, staleGateOpen = true, nowMillis = ts + hour)

    private fun install(
        file: GenerationFile,
        store: StoreLayout = intermediates,
        serve: (StoredGeneration) -> DatasetGeneration?,
    ): InstallResult = installRecords(file, store, snapshot, publication(), null, logger, serve = serve)

    @Test
    fun `installRecords fails closed when the load-back or the serve does not give this generation`() {
        val file = storedFile()
        val epoch = snapshot.snapshot.generationEpoch
        val served = { stored: StoredGeneration -> dataset().serve(stored, null) }
        // The serve refuses it, gives another generation's id, or another file's name: STORE_FAILED, nothing published.
        for (serve in listOf<(StoredGeneration) -> DatasetGeneration?>(
            { null },
            { served(it)?.copy(generationId = "0", preload = null) },
            { served(it)?.copy(generationFile = "other") },
        )) {
            val failed = assertIs<InstallResult.Failed>(install(file, serve = serve))
            assertEquals(SyncFailure.STORE_FAILED to false, failed.failure to failed.activated)
            assertEquals(epoch, snapshot.snapshot.generationEpoch)
        }
        // A serve that throws a fatal error: INTERNAL_ERROR, nothing published.
        val fatal = assertIs<InstallResult.Failed>(install(file) { throw OutOfMemoryError("test") })
        assertEquals(SyncFailure.INTERNAL_ERROR, fatal.failure)
        // A load-back that does not read: STORE_FAILED.
        storage.hidden = { "/generations/" in it }
        val unread = assertIs<InstallResult.Failed>(install(file, serve = served))
        assertEquals(SyncFailure.STORE_FAILED, unread.failure)
        storage.hidden = { false }
        // With no updater to write, the install flips and writes nothing more.
        val updater = intermediates.updater(ts + hour)
        assertIs<InstallResult.Installed>(install(file, serve = served))
        assertEquals(updater, intermediates.updater(ts + hour))
    }

    @Test
    fun `installRecords refuses a file of another dataset or channel before anything is written`() {
        val file = storedFile()
        val names = storage.names()
        val other =
            GenerationFile(
                Dataset.ONECRL,
                null,
                file.freshness,
                null,
                file.signature,
                file.signerLeafSha256,
                file.records,
                file.lastModified,
            )
        // The refusal is a non-fatal throw at the install's first step, a store step: STORE_FAILED.
        val failed = assertIs<InstallResult.Failed>(install(other) { error("never served") })
        assertEquals(SyncFailure.STORE_FAILED to false, failed.failure to failed.activated)
        assertEquals(names, storage.names())
    }

    @Test
    fun `a Load step 2 callback that throws fails the load, and a fatal one propagates`() {
        val name = checkNotNull(storedFile().let { preloadLive() })
        val throwing = StoreLayout(storage, Dataset.INTERMEDIATES, null, places = { error("schema") })
        assertEquals(StoreRead.Malformed, throwing.stored(name))
        val fatal = StoreLayout(storage, Dataset.INTERMEDIATES, null, places = { throw OutOfMemoryError("test") })
        assertFailsWith<OutOfMemoryError> { fatal.stored(name) }
        val blobs = StoreLayout(storage, Dataset.INTERMEDIATES, null, blobsOf = { error("blobs") })
        assertEquals(StoreRead.Malformed, blobs.stored(name))
    }

    private fun dataset(): IntermediatesDatasetSync =
        IntermediatesDatasetSync(
            client(preloadServer().fetcher, sources).forDataset(Dataset.INTERMEDIATES),
            intermediates,
            snapshot,
            logger,
        )

    @Test
    fun `a record whose signed size disagrees with its body is ATTACHMENT_MISMATCH, its hash right or not`() {
        val r = pres[1]
        pres = listOf(pres[0], Pre(r.id, r.body, ts, size = r.body.size + 1L), pres[2])
        bundle = bundleOf()
        val server = preloadServer()
        preloadSync(server).assert(SyncFailure.ATTACHMENT_MISMATCH)
        // Its bundle entry is of another size, so it is fetched, and the body is one byte short of the signed size.
        assertEquals(listOf(attachments + r.location), server.attachmentFetches())
        assertNull(preloadLive())
    }

    @Test
    fun `a stored blob is reused only at its signed size, so a newer record of its hash and another size fails`() {
        bundle = bundleOf()
        preloadSync(preloadServer()).assert(SyncOutcome.INSTALLED)
        val first = preloadLive()
        val next = ts + day
        val odd = Pre(pre(9).id, pres[0].body, next, size = pres[0].body.size + 1L)
        preload.ts = next
        pres = pres + odd
        val server = preloadServer()
        preloadSync(server, now = next + hour).assert(SyncFailure.ATTACHMENT_MISMATCH)
        assertEquals(listOf(attachments + odd.location), server.attachmentFetches())
        assertEquals(first, preloadLive())
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(ts, preloadUpdater(next + hour).watermarkMillis)
    }

    @Test
    fun `a pointer read that throws fails the install before any attachment is written`() {
        // The start-time store step reads the pointer first; the install's read before its first write is the second.
        var reads = 0
        storage.failRead = { if (it == "intermediates/all/current" && ++reads == 2) IOException("pointer") else null }
        val run = preloadSync(preloadServer())
        run.assert(SyncFailure.STORE_FAILED)
        assertIs<IOException>(run.result.cause)
        assertTrue(blobs().isEmpty(), "${blobs()}")
        assertTrue(intermediates.generationNames().isEmpty())
    }

    @Test
    fun `a store read that throws in the install's load-back is STORE_FAILED with its own cause`() {
        // Blob reads fail only once a generation file is written: the load-back's, never the reuse check's.
        storage.failRead = {
            val loadBack = storage.inner.names().any { n -> n.startsWith("intermediates/all/generations/") }
            if (loadBack && it.startsWith("intermediates/all/blobs/")) IOException("disk") else null
        }
        val run = preloadSync(preloadServer())
        run.assert(SyncFailure.STORE_FAILED)
        assertIs<IOException>(run.result.cause)
        assertNull(generation(Dataset.INTERMEDIATES).generationId)
        assertNull(preloadLive())
    }

    @Test
    fun `a fatal error from a store read in the load-back is INTERNAL_ERROR with that error as its cause`() {
        storage.failRead = {
            val loadBack = storage.inner.names().any { n -> n.startsWith("intermediates/all/generations/") }
            if (loadBack && it.startsWith("intermediates/all/blobs/")) OutOfMemoryError("test") else null
        }
        val run = preloadSync(preloadServer())
        run.assert(SyncFailure.INTERNAL_ERROR)
        assertIs<OutOfMemoryError>(run.result.cause)
        assertNull(generation(Dataset.INTERMEDIATES).generationId)
    }

    @Test
    fun `the attachment base's Backoff counts when the bundle supplies every attachment`() {
        bundle = bundleOf()
        val server = preloadServer()
        server.overrides["$base/"] = {
            response(
                200,
                """{"capabilities":{"attachments":{"base_url":"$attachments"}}}""".encodeToByteArray(),
                "Backoff" to "600",
            )
        }
        val now = ts + hour
        preloadSync(server, now = now).assert(SyncOutcome.INSTALLED)
        assertEquals(emptyList(), server.attachmentFetches())
        assertEquals(now + 600_000, preloadUpdater(now).sources.getValue(source.sourceId).backoffUntilMillis)
    }

    @Test
    fun `a changeset whose signature fails fetches no attachment and installs nothing`() {
        bundle = bundleOf()
        val server = preloadServer()
        val good = preload.records
        preload.answer = {
            // Signed over other records than those served.
            ok(
                """{"changes":[${good.joinToString(",")}],"timestamp":$ts,"metadata":{"signatures":""" +
                    """[{"x5u":"$x5u","signature":"${sign(good.dropLast(1), ts)}","mode":"p384ecdsa"}]}}""",
            )
        }
        val run = preloadSync(server)
        assertEquals(SyncOutcome.FAILED, run.result.outcome, "${run.result}")
        assertEquals(emptyList(), server.attachmentRequests())
        assertNull(preloadLive())
        assertTrue(blobs().isEmpty())
    }

    @Test
    fun `each attachment request is capped at its signed size and the bundle request at MAX_FILTER_BYTES`() {
        bundle = null
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        val requests = server.fetcher.requests.filter { it.url.startsWith(attachments) }
        assertEquals(
            listOf(RevoktLimits.MAX_FILTER_BYTES) + pres.map { it.size },
            requests.map { it.maxBodyBytes },
        )
    }
}
