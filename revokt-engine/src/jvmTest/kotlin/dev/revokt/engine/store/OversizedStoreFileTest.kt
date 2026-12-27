// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.store

import dev.revokt.ChromeCrlSet
import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktLogger
import dev.revokt.WarningCode
import dev.revokt.engine.crlset.CrlSetStore
import dev.revokt.engine.runtime.emptySnapshot
import dev.revokt.engine.update.OneCrlDatasetSync
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.verify.JcaSignatureVerifier
import org.junit.jupiter.api.Assumptions
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A store file damaged into one longer than any array is malformed, as any other damage is, so what comes after it is
 * still tried (spec §6.5, store.md). The files are sparse: they take no space where the file system has holes.
 */
@OptIn(ExperimentalPathApi::class)
class OversizedStoreFileTest {
    private fun withStore(block: (Path, DirectoryStorage) -> Unit) {
        val dir = Files.createTempDirectory("revokt-oversized")
        try {
            Assumptions.assumeTrue(dir.fileSystem.supportedFileAttributeViews().contains("posix"), "sparse files")
            block(dir.resolve("s"), DirectoryStorage(dir.resolve("s")))
        } finally {
            dir.deleteRecursively()
        }
    }

    /** [key]'s file, created when absent, at 3 GiB. */
    private fun inflate(
        root: Path,
        storage: StorageBackend,
        key: String,
    ) {
        if (key !in storage.names()) storage.write(key, byteArrayOf(1))
        RandomAccessFile(root.resolve(key).toFile(), "rw").use { it.setLength(3L shl 30) }
    }

    @Test
    fun `an oversized generation file, pointer and updater record are malformed`() =
        withStore { root, storage ->
            val layout = StoreLayout(storage, Dataset.CRLITE, CrliteChannel.COMPAT)
            inflate(root, storage, layout.generationKey(LIVE))
            inflate(root, storage, "${layout.root}/current")
            inflate(root, storage, "${layout.root}/updater.json")
            assertEquals(StoreRead.Malformed, layout.readGeneration(LIVE))
            assertEquals(StoreRead.Malformed, layout.pointer())
            assertEquals(StoreRead.Malformed, layout.updater(NOW))
        }

    @Test
    fun `an oversized blob mismatches, and the next write of it heals it`() =
        withStore { root, storage ->
            val layout = StoreLayout(storage, Dataset.CRLITE, CrliteChannel.COMPAT)
            val body = byteArrayOf(1, 2, 3)
            val signed = signedBlob(body)
            layout.putBlob(body)
            inflate(root, storage, layout.blobKey(signed.sha256))
            assertEquals(BlobState.MISMATCH, layout.blob(signed))
            assertNull(layout.checkedBlob(signed))
            assertNull(layout.readBlob(signed))
            assertEquals(BlobWrite.REWRITTEN, layout.putBlob(body))
            assertContentEquals(body, layout.readBlob(signed))
        }

    @Test
    fun `an oversized CRLSet file is malformed`() =
        withStore { root, storage ->
            val source = ChromeCrlSet.FULL
            val store = CrlSetStore(storage, source, JcaSignatureVerifier(), RevoktLimits.MAX_CRX_BYTES)
            inflate(root, storage, store.generationKey(LIVE))
            inflate(root, storage, "${store.root}/current")
            inflate(root, storage, "${store.root}/updater.json")
            assertEquals(StoreRead.Malformed, store.load(LIVE))
            assertEquals(StoreRead.Malformed, store.pointer())
            assertEquals(StoreRead.Malformed, store.updater(NOW))
        }

    @Test
    fun `an oversized store version is STORE_UNREADABLE`() =
        withStore { root, storage ->
            inflate(root, storage, StoreVersion.KEY)
            StoreOpen.open(storage, RevoktLogger { _, _, _ -> }).use {
                assertTrue(it.fallback)
                assertEquals(WarningCode.STORE_UNREADABLE, it.warning)
            }
            assertEquals(3L shl 30, Files.size(root.resolve(StoreVersion.KEY)), "the store is left as it is")
        }

    @Test
    fun `after an oversized live previous is read, and the load is settled`() =
        withStore { root, storage ->
            val reads = ArrayList<String>()
            val recording =
                object : StorageBackend by storage {
                    override fun read(
                        name: String,
                        maxBytes: Long,
                    ): ByteArray? {
                        reads += name.substringAfterLast('/')
                        return storage.read(name, maxBytes)
                    }
                }
            val layout = OneCrlDatasetSync.layout(recording, 4L shl 20, 1024)
            storage.write(layout.generationKey(PREVIOUS), byteArrayOf(1))
            layout.point(Pointer(LIVE, PREVIOUS))
            inflate(root, storage, layout.generationKey(LIVE))
            val snapshot = SnapshotRef(emptySnapshot(false, false, 0, listOf(Dataset.ONECRL)))
            val chain = OneCrlDatasetSync.seedOnlyChain(layout, snapshot, RevoktLogger { _, _, _ -> })
            assertEquals(2, chain.recover(NOW), "each malformed file is one store failure")
            assertFalse(chain.unresolved)
            assertEquals(listOf("current", "updater.json", LIVE, PREVIOUS), reads)
        }

    private companion object {
        const val NOW = 1_800_000_000_000L
        val LIVE = "a".repeat(64)
        val PREVIOUS = "b".repeat(64)
    }
}
