// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.SyncStopReason
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.json
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import okio.ByteString.Companion.toByteString
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * [installRecords], the install of a dataset that places no record (onecrl.md §2, store.md, spec §6.5's order with no
 * engine step): the generation file alone, loaded back and served before the publish, then the flip and `updater.json`;
 * each failure before the publish leaves the snapshot and the pointer as they were, and after it says so.
 */
internal class RecordsInstallTest : MultiDatasetFixture() {
    private val layout = OneCrlDatasetSync.layout(storage, 1L shl 20, 1_024)
    private val before =
        GenerationSnapshot(
            7,
            mapOf(
                Dataset.CRLITE to DatasetGeneration(null, null, false, null, null, false, false),
                Dataset.ONECRL to DatasetGeneration(null, null, false, null, null, false, false),
            ),
        ).also { snapshot.publish(it) }
    private val publication =
        Publication(
            fromSeed = false,
            seedFormat = null,
            staleGateOpen = true,
            nowMillis =
                ts + hour,
        )
    private val updater = UpdaterRecord(watermarkMillis = ts)
    private val sync =
        OneCrlDatasetSync(client(Server().fetcher, sources).forDataset(Dataset.ONECRL), layout, snapshot, logger)

    private fun file(
        at: Long = ts,
        pad: Int = 0,
    ): GenerationFile =
        GenerationFile(
            dataset = Dataset.ONECRL,
            channel = null,
            freshness = Freshness.LAST_VERIFIED_POLL,
            seedFormat = null,
            signature = ByteArray(96) { 1 }.toByteString(),
            signerLeafSha256 = ByteArray(32) { 2 }.toByteString(),
            records =
                listOf(
                    json("""{"id":"r","issuerName":"MAA=","pad":"${"x".repeat(pad)}","serialNumber":"AQ=="}"""),
                ),
            lastModified = at,
        )

    private fun install(
        file: GenerationFile = file(),
        store: StoreLayout = layout,
        serve: (StoredGeneration) -> DatasetGeneration? = { sync.serve(it, updater) },
    ): InstallResult = installRecords(file, store, snapshot, publication, updater, logger, serve = serve)

    @Test
    fun `an install writes the file alone, publishes it with evidence, flips the pointer, writes updater json`() {
        val installed = assertIs<InstallResult.Installed>(install())
        assertEquals("$ts", installed.generationId)
        assertEquals(8, installed.generationEpoch)
        assertEquals(
            false to false,
            installed.healed to installed.prunable,
            "no pointer before: nothing to prune after",
        )
        val live = snapshot.snapshot.datasets.getValue(Dataset.ONECRL)
        assertEquals(installed.name, live.generationFile)
        assertTrue(live.pathEvidence != null)
        assertEquals(Pointer(installed.name, null), (layout.pointer() as StoreRead.Found).value)
        assertEquals(ts, (layout.updater(ts + hour) as StoreRead.Found).value.record.watermarkMillis)
        assertEquals(
            setOf(layout.generationKey(installed.name), "onecrl/all/current", "onecrl/all/updater.json"),
            storage.names().toSet(),
        )
        // The next install over a pointer that read is prunable, the first kept as previous.
        val next = assertIs<InstallResult.Installed>(install(file(ts + hour)))
        assertEquals(true, next.prunable)
        assertEquals(Pointer(next.name, installed.name), (layout.pointer() as StoreRead.Found).value)
    }

    @Test
    fun `a malformed pointer is healed, and that install is not prunable`() {
        storage.write("onecrl/all/current", "{".encodeToByteArray())
        val installed = assertIs<InstallResult.Installed>(install())
        assertEquals(true to false, installed.healed to installed.prunable)
        assertEquals(1, installed.storeFailures)
    }

    @Test
    fun `a pointed generation that is absent or malformed makes the install not prunable, deleting nothing`() {
        for (rot in listOf<(String) -> Unit>({ storage.delete(it) }, { storage.write(it, "{}".encodeToByteArray()) })) {
            storage.names().toList().forEach(storage::delete)
            snapshot.publish(before)
            val first = assertIs<InstallResult.Installed>(install())
            rot(layout.generationKey(first.name))
            val names = storage.names().toSet()
            val next = assertIs<InstallResult.Installed>(install(file(ts + hour)))
            assertEquals(false to false, next.healed to next.prunable)
            assertEquals(1, next.storeFailures, "the unreadable pointed generation, counted once")
            assertTrue(storage.names().containsAll(names), "nothing deleted")
            // No previous qualifies: the pointed one does not read.
            assertEquals(Pointer(next.name, null), (layout.pointer() as StoreRead.Found).value)
        }
    }

    @Test
    fun `a pointed generation whose read throws fails the install before anything is written or flipped`() {
        val first = assertIs<InstallResult.Installed>(install())
        val pointer = (layout.pointer() as StoreRead.Found).value
        val names = storage.names().toSet()
        val published = snapshot.snapshot
        storage.failRead = { if (it == layout.generationKey(first.name)) IOException("read") else null }
        val failed = assertIs<InstallResult.Failed>(install(file(ts + hour)))
        assertEquals(SyncStopReason.STORE_FAILED to false, failed.stopReason to failed.served)
        assertIs<IOException>(failed.cause)
        storage.failRead = { null }
        assertEquals(pointer, (layout.pointer() as StoreRead.Found).value)
        assertEquals(names, storage.names().toSet())
        assertSame(published, snapshot.snapshot)
    }

    @Test
    fun `a file of another dataset is STORE_FAILED before anything is written`() {
        val other = StoreLayout(storage, Dataset.INTERMEDIATES, null)
        val failed = assertIs<InstallResult.Failed>(install(store = other) { error("unexpected serve") })
        assertTrue(storage.names().isEmpty())
        assertEquals(SyncStopReason.STORE_FAILED to false, failed.stopReason to failed.served)
        assertEquals(1, failed.storeFailures)
        assertSame(before, snapshot.snapshot)
    }

    @Test
    fun `a file over the cap is STORE_FAILED with nothing written or published`() {
        val failed = assertIs<InstallResult.Failed>(install(file(pad = 2 shl 20)))
        assertEquals(SyncStopReason.STORE_FAILED to false, failed.stopReason to failed.served)
        assertEquals(1, failed.storeFailures)
        assertTrue(storage.names().isEmpty())
        assertSame(before, snapshot.snapshot)
    }

    @Test
    fun `a write that throws or does not load back is STORE_FAILED, nothing published`() {
        storage.failWrite = { IOException("disk full") }
        val thrown = assertIs<InstallResult.Failed>(install())
        assertEquals(SyncStopReason.STORE_FAILED to false, thrown.stopReason to thrown.served)
        assertIs<IOException>(thrown.cause)
        storage.failWrite = { null }
        // A store that drops the write: the load-back finds no file.
        storage.hidden = { it.startsWith("onecrl/all/generations/") }
        val lost = assertIs<InstallResult.Failed>(install())
        assertEquals(SyncStopReason.STORE_FAILED to false, lost.stopReason to lost.served)
        assertSame(before, snapshot.snapshot)
        assertEquals(StoreRead.Absent, layout.pointer())
    }

    @Test
    fun `a serve that refuses the file is STORE_FAILED, one that throws INTERNAL_ERROR, a fatal one INTERNAL_ERROR`() {
        val refused = assertIs<InstallResult.Failed>(install(serve = { null }))
        assertEquals(SyncStopReason.STORE_FAILED to false, refused.stopReason to refused.served)
        val threw = assertIs<InstallResult.Failed>(install(serve = { error("boom") }))
        assertEquals(SyncStopReason.INTERNAL_ERROR to false, threw.stopReason to threw.served)
        val fatal = assertIs<InstallResult.Failed>(install(serve = { throw OutOfMemoryError("test") }))
        assertEquals(SyncStopReason.INTERNAL_ERROR to false, fatal.stopReason to fatal.served)
        assertSame(before, snapshot.snapshot)
        assertEquals(StoreRead.Absent, layout.pointer())
    }

    @Test
    fun `a serve with another generation id is STORE_FAILED before publication`() {
        assertServeMismatch { it.copy(generationId = "${ts + hour}") }
    }

    @Test
    fun `a serve with another generation file is STORE_FAILED before publication`() {
        assertServeMismatch { it.copy(generationFile = "0".repeat(64)) }
    }

    private fun assertServeMismatch(mismatch: (DatasetGeneration) -> DatasetGeneration) {
        val failed = assertIs<InstallResult.Failed>(install { mismatch(assertNotNull(sync.serve(it, updater))) })
        assertEquals(SyncStopReason.STORE_FAILED to false, failed.stopReason to failed.served)
        assertEquals(1, failed.storeFailures)
        assertSame(before, snapshot.snapshot)
        // Load-back needed the generation file. Neither current nor updater.json was written.
        val name = layout.generationNames().single()
        assertEquals(setOf(layout.generationKey(name)), storage.names().toSet())
    }

    @Test
    fun `a flip or updater json write that fails after the publish is STORE_FAILED with the generation activated`() {
        storage.failWrite = { if (it == "onecrl/all/current") IOException("flip") else null }
        val flip = assertIs<InstallResult.Failed>(install())
        assertEquals(SyncStopReason.STORE_FAILED to true, flip.stopReason to flip.served)
        assertEquals(
            "$ts",
            snapshot.snapshot.datasets
                .getValue(Dataset.ONECRL)
                .generationId,
        )
        assertEquals(StoreRead.Absent, layout.pointer())
        storage.failWrite = { if (it == "onecrl/all/updater.json") OutOfMemoryError("test") else null }
        val fatal = assertIs<InstallResult.Failed>(install(file(ts + hour)))
        assertEquals(SyncStopReason.INTERNAL_ERROR to true, fatal.stopReason to fatal.served)
        assertNull((layout.updater(ts + hour) as? StoreRead.Found)?.value)
    }
}
