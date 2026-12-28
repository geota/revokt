// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.RevoktPolicy
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.store.DirectoryStorage
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** The start's recovery past generation files longer than any array, in a real directory (spec §6.5, store.md). */
@OptIn(ExperimentalPathApi::class)
internal class OversizedStoreRecoveryTest : SeedFixture() {
    /** A start over [disk] with a seed older than anything stored: the `CRLITE` generation it serves. */
    private fun started(disk: StorageBackend): DatasetGeneration {
        reset(keepStore = true)
        val bytes = Seed(ts = ts - hour).bytes()
        val runtime =
            CrliteRuntime(
                seed = Counted { bytes }.source,
                channel = CrliteChannel.COMPAT,
                crlite = true,
                fetchingSource = false,
                engine = TestEngine(),
                verifier = verifier,
                policy = RevoktPolicy.DEFAULT,
                pinnedRootSpkis = pinned,
                storage = disk,
                logger = logger,
            )
        val now = ts + 2 * hour
        runtime.startTask(runtime.startSeed(false, now)) { now }
        assertFalse(runtime.storeReadUnresolved)
        return assertNotNull(runtime.snapshot.snapshot.datasets[Dataset.CRLITE])
    }

    /** Makes the generation file [name] 3 GiB long; sparse, so it takes no space where the file system has holes. */
    private fun inflate(
        root: Path,
        name: String,
    ) = RandomAccessFile(root.resolve(store.generationKey(name)).toFile(), "rw").use { it.setLength(3L shl 30) }

    @Test
    fun `an oversized live falls to a valid previous, and with that oversized too to the seed`() {
        val previous = installedAt(ts)
        val live = installedAt(ts + hour)
        val dir = Files.createTempDirectory("revokt-oversized")
        try {
            val root = dir.resolve("s")
            val disk = DirectoryStorage(root)
            for (key in storage.inner.names()) disk.write(key, storage.inner.read(key)!!)

            inflate(root, live)
            assertEquals(previous, started(disk).generationFile)

            inflate(root, previous)
            val served = started(disk)
            assertTrue(served.fromSeed)
            assertEquals(ts - hour, served.sourceTimestampMillis)
        } finally {
            dir.deleteRecursively()
        }
    }
}
