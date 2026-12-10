// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.json
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.json.CanonicalJson
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.GenerationFileJson
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import okio.ByteString.Companion.decodeHex
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §7.4 "The generation" and store.md: an `INTERMEDIATES` generation is the store's generation file with one blob
 * per record; Load's step 2 is the intermediates schema, step 3 re-hashes every record's blob and step 4 builds the
 * preload set, a missing or rotted blob failing the load; an install is the bodies, the generation file, its load-back,
 * the publish and the pointer flip; and prune keeps the blobs the generations it keeps name.
 */
internal class PreloadStoreTest : PreloadFixture() {
    private fun dataset(): IntermediatesDatasetSync =
        IntermediatesDatasetSync(
            client(preloadServer().fetcher, sources).forDataset(Dataset.INTERMEDIATES),
            intermediates,
            snapshot,
            logger,
        )

    /** The snapshot as a fresh start has it: no `INTERMEDIATES` generation loaded. */
    private fun restart() {
        snapshot.publish(
            GenerationSnapshot(
                snapshot.snapshot.generationEpoch + 1,
                mapOf(Dataset.INTERMEDIATES to DatasetGeneration(null, null, false, null, null, false, false)),
                null,
            ),
        )
    }

    private fun install(
        at: Long,
        records: List<Pre>,
    ) {
        preload.ts = at
        pres = records
        bundle = bundleOf()
        preloadSync(preloadServer(), now = at + hour).assert(SyncOutcome.INSTALLED)
    }

    @Test
    fun `the start task's store step serves the stored generation with its preload set, aged from its verified poll`() {
        install(ts, pres)
        restart()
        val d = dataset()
        assertEquals(0, d.recover(ts + day))
        val served = generation(Dataset.INTERMEDIATES)
        assertEquals("$ts", served.generationId)
        assertEquals(ts + hour, served.sourceTimestampMillis)
        assertEquals(ts, served.signedTimestampMillis)
        assertEquals(3, preloadSet().certificates.size)
        assertEquals("$ts", preloadSet().generationId)
    }

    @Test
    fun `a missing blob fails the load of live, and the previous generation is served`() {
        install(ts, pres)
        val first = checkNotNull(preloadLive())
        val next = ts + day
        val added = pre(4, next)
        install(next, pres + added)
        assertEquals(first, (intermediates.pointer() as StoreRead.Found).value.previous)
        storage.inner.delete(intermediates.blobKey(added.hash.decodeHex()))
        restart()
        assertEquals(1, dataset().recover(next + day))
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(3, preloadSet().certificates.size)
        // previous is not the verified poll's: it ages from its own signed <ts>.
        assertEquals(ts, generation(Dataset.INTERMEDIATES).sourceTimestampMillis)
    }

    @Test
    fun `a blob that does not re-hash fails the load, and with no previous nothing is served`() {
        install(ts, pres)
        val key = intermediates.blobKey(pres[1].hash.decodeHex())
        storage.inner.write(key, "rotted".encodeToByteArray())
        restart()
        assertEquals(1, dataset().recover(ts + day))
        assertNull(generation(Dataset.INTERMEDIATES).generationId)
        assertNull(generation(Dataset.INTERMEDIATES).preload)
    }

    @Test
    fun `a blob read that throws leaves the dataset unresolved and serves nothing`() {
        install(ts, pres)
        restart()
        storage.failRead = { if (it.startsWith("intermediates/all/blobs/")) IOException("disk") else null }
        val d = dataset()
        d.recover(ts + day)
        assertTrue(d.unresolved)
        assertNull(generation(Dataset.INTERMEDIATES).generationId)
    }

    @Test
    fun `an install whose preload set does not build from its load-back fails, nothing published or flipped`() {
        storage.hidden = { it.startsWith("intermediates/all/blobs/") }
        val run = preloadSync(preloadServer())
        run.assert(SyncFailure.STORE_FAILED)
        assertNull(preloadLive())
        assertNull(generation(Dataset.INTERMEDIATES).generationId)
        assertNull(preloadUpdater().watermarkMillis)
        assertTrue(run.storeFailures >= 1)
    }

    @Test
    fun `prune after an install keeps the blobs of live and previous and deletes those of no kept generation`() {
        install(ts, listOf(pre(1), pre(2)))
        install(ts + day, listOf(pre(1), pre(3, ts + day)))
        // live names 1 and 3, previous 1 and 2: every blob kept.
        assertEquals(setOf(pre(1), pre(2), pre(3)).map { it.hash }.toSet(), blobs())
        install(ts + 2 * day, listOf(pre(3, ts + day), pre(4, ts + 2 * day)))
        // live names 3 and 4, previous 1 and 3: 2's blob is named by no kept generation.
        assertEquals(setOf(pre(1), pre(3), pre(4)).map { it.hash }.toSet(), blobs())
        assertEquals(2, intermediates.generationNames().size)
        val live = assertNotNull(preloadLive())
        assertTrue(intermediates.blobsMatch((intermediates.stored(live) as StoreRead.Found).value))
    }

    @Test
    fun `a generation whose blob rotted does not qualify as previous, and its failure is counted`() {
        install(ts, listOf(pre(1), pre(2)))
        val key = intermediates.blobKey(pre(2).hash.decodeHex())
        storage.inner.write(key, "rotted".encodeToByteArray())
        preload.ts = ts + day
        pres = listOf(pre(1), pre(3, ts + day))
        bundle = bundleOf()
        val run = preloadSync(preloadServer(), now = ts + day + hour)
        run.assert(SyncOutcome.INSTALLED)
        assertNull((intermediates.pointer() as StoreRead.Found).value.previous)
        assertTrue(run.storeFailures >= 1, "${run.storeFailures}")
    }

    @Test
    fun `Load's step 2 refuses a generation file whose records fail the schema`() {
        install(ts, pres)
        val name = checkNotNull(preloadLive())
        val file = (intermediates.readGeneration(name) as StoreRead.Found).value
        val strict = IntermediatesDatasetSync.layout(storage, intermediates.maxJsonBytes, 2)
        // Three records over a cap of two: the file does not place.
        assertEquals(StoreRead.Malformed, strict.stored(name))
        assertEquals(3, file.records.size)
        assertEquals(3, (intermediates.stored(name) as StoreRead.Found).value.blobs.size)
    }

    /** The live generation file rewritten with [records] and [freshness]/[seedFormat], stored and named live. */
    private fun rewrite(
        records: (List<JsonObject>) -> List<JsonObject> = { it },
        freshness: Freshness = Freshness.LAST_VERIFIED_POLL,
        seedFormat: Int? = null,
    ): String {
        val file = (intermediates.readGeneration(checkNotNull(preloadLive())) as StoreRead.Found).value
        val changed =
            GenerationFile(
                Dataset.INTERMEDIATES,
                null,
                freshness,
                seedFormat,
                file.signature,
                file.signerLeafSha256,
                records(file.records),
                file.lastModified,
            )
        val name = intermediates.putGeneration(GenerationFileJson.write(changed))
        intermediates.point(Pointer(name, null))
        return name
    }

    @Test
    fun `Load's step 2 refuses an intermediates file that is not LAST_VERIFIED_POLL, or carries a seedFormat`() {
        install(ts, pres)
        assertEquals(StoreRead.Malformed, intermediates.stored(rewrite(freshness = Freshness.RECORD_LAST_MODIFIED)))
        // A seed's file (SEED_SIGNED_TIME with its seedFormat; GenerationFile ties the two together).
        assertEquals(
            StoreRead.Malformed,
            intermediates.stored(rewrite(freshness = Freshness.SEED_SIGNED_TIME, seedFormat = 1)),
        )
        assertIs<StoreRead.Found<*>>(intermediates.stored(rewrite()))
    }

    @Test
    fun `Load's step 3 refuses a blob of another size than its record signs, whatever its hash`() {
        install(ts, pres)
        val name =
            rewrite(records = { records ->
                records.map { r ->
                    val text = CanonicalJson.write(r).decodeToString()
                    val size = pres.first { it.id == (r["id"] as JsonString).value }.size
                    json(text.replace("\"size\":$size", "\"size\":${size + 1}"))
                }
            })
        restart()
        assertEquals(1, dataset().recover(ts + day))
        assertNull(generation(Dataset.INTERMEDIATES).generationId)
        assertTrue(!intermediates.blobsMatch((intermediates.stored(name) as StoreRead.Found).value))
    }

    @Test
    fun `prune keeps a newer generation the pointer does not name, and its blobs`() {
        install(ts, listOf(pre(1)))
        // A newer install whose flip fails: its file and blobs are stored, named by no pointer.
        storage.failWrite = { if (it == "intermediates/all/current") IllegalStateException("flip") else null }
        preload.ts = ts + 2 * day
        pres = listOf(pre(1), pre(3, ts + 2 * day))
        bundle = bundleOf()
        preloadSync(preloadServer(), now = ts + 2 * day + hour).assert(SyncFailure.STORE_FAILED)
        storage.failWrite = { null }
        val newer = intermediates.generationNames() - setOf(checkNotNull(preloadLive()))
        // A fresh start serves live, then an install between the two prunes.
        restart()
        dataset().recover(ts + 2 * day + 2 * hour)
        preload.ts = ts + day
        pres = listOf(pre(1), pre(2, ts + day))
        bundle = bundleOf()
        preloadSync(preloadServer(), now = ts + 3 * day).assert(SyncOutcome.INSTALLED)
        assertTrue(intermediates.generationNames().containsAll(newer), "${intermediates.generationNames()}")
        assertTrue(pre(3).hash in blobs(), "${blobs()}")
    }

    @Test
    fun `an UNCHANGED sync of an older served generation leaves a newer readable pointer as it is`() {
        install(ts, pres)
        install(ts + day, pres + pre(4, ts + day))
        val newer = checkNotNull(preloadLive())
        val older = checkNotNull((intermediates.pointer() as StoreRead.Found).value.previous)
        // A start that served the older one: its blob for record 4 was unreadable then.
        restart()
        val key = intermediates.blobKey(pre(4).hash.decodeHex())
        val saved = checkNotNull(storage.inner.read(key))
        storage.inner.delete(key)
        dataset().recover(ts + day + hour)
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        // The server serves the older <ts> the served generation has: UNCHANGED, and no re-flip back, since the newer
        // live still passes Load's steps 1 and 2 (its blob is step 3's).
        preload.ts = ts
        pres = pres.filter { it.lastModified == ts }
        preloadSync(preloadServer(), now = ts + 2 * day).assert(SyncOutcome.UNCHANGED)
        assertEquals(newer, preloadLive())
        assertEquals(older, (intermediates.pointer() as StoreRead.Found).value.previous)
        storage.inner.write(key, saved)
    }
}
