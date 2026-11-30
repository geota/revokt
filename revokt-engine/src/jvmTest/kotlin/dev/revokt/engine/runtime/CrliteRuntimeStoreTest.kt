// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.LogLevel
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.WarningCode
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.store.DirectoryStorage
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreKeys
import dev.revokt.engine.store.StoreLockedException
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.Timeout
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The runtime's store step over `DirectoryStorage` on a real directory (spec §5.1, §6.5; test-plan.md (e)): `openStore()`
 * before the seed steps and `closeStore()` at close, a seed installed into the directory and served from it after a
 * restart, and the in-memory fallback, where the seed installs in memory, the directory is untouched and unlocked, and
 * the lock is never tried again.
 */
@OptIn(ExperimentalPathApi::class)
internal class CrliteRuntimeStoreTest : SeedFixture() {
    private val now = ts + 2 * hour

    private fun withRoot(block: (Path) -> Unit) {
        val dir = Files.createTempDirectory("revokt-runtime-store")
        try {
            block(dir.resolve("s"))
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun runtime(
        storage: StorageBackend,
        engine: TestEngine = TestEngine(),
    ): CrliteRuntime {
        val bytes = Seed(ts = ts).bytes()
        return CrliteRuntime(
            seed = Counted { bytes }.source,
            channel = CrliteChannel.COMPAT,
            crlite = true,
            fetchingSource = false,
            engine = engine,
            verifier = verifier,
            policy = RevoktPolicy.DEFAULT,
            pinnedRootSpkis = pinned,
            storage = storage,
            logger = logger,
        )
    }

    /** `start()`'s runtime steps in order: the store, the seed's, then the start task. */
    private fun CrliteRuntime.start() {
        openStore()
        val load = startSeed(soleSeed = false, nowMillis = now)
        startTask(load) { now }
    }

    private fun CrliteRuntime.crlite(): DatasetGeneration = assertNotNull(snapshot.snapshot.datasets[Dataset.CRLITE])

    /** Every regular file under [root] but `.lock`, by relative path. */
    private fun tree(root: Path): Map<String, List<Byte>> =
        if (!Files.exists(root)) {
            emptyMap()
        } else {
            Files.walk(root).use { s ->
                s
                    .filter { Files.isRegularFile(it) && it.fileName.toString() != StoreKeys.LOCK }
                    .toList()
                    .associate { root.relativize(it).joinToString("/") to Files.readAllBytes(it).toList() }
            }
        }

    private fun locked(root: Path): Boolean =
        try {
            DirectoryStorage(root, lockWaitMillis = 0).lock().close()
            false
        } catch (_: StoreLockedException) {
            true
        }

    /** The state `Revokt` would publish in `STARTED` (spec §4). */
    private fun CrliteRuntime.state(): RevoktState =
        state(RevoktLifecycle.STARTED, Enforcement.ENFORCE, emptyList(), null, now)

    private fun warned(code: WarningCode): Boolean =
        recording.messages.any { it.first == LogLevel.WARN && it.second.startsWith("$code: ") }

    @Test
    fun `data-path (e) the seed installs into the directory under the lock, and a restart serves it from there`() =
        withRoot { root ->
            val first = runtime(DirectoryStorage(root))
            first.start()
            assertFalse(first.storageFallback)
            assertFalse(first.state().storageFallback)
            assertEquals(emptyList(), first.state().warnings)
            assertTrue(locked(root), "held from openStore() to closeStore()")
            val files = tree(root)
            assertEquals("1", files["store.version"]?.toByteArray()?.decodeToString())
            assertTrue("crlite/compat/current" in files, "${files.keys}")
            val served = first.crlite().generationFile
            first.closeStore()
            assertFalse(locked(root))

            val engine = TestEngine()
            val second = runtime(DirectoryStorage(root), engine)
            second.start()
            assertEquals(served, second.crlite().generationFile)
            assertEquals(files, tree(root), "a live not older than the seed is served, and nothing is written")
            assertEquals(listOf("$ts/${delta.id}"), engine.prepared)
            second.closeStore()
            assertFalse(locked(root))
        }

    @Test
    fun `data-path (e) a newer layout runs in memory, where the seed installs, the directory untouched and unlocked`() =
        withRoot { root ->
            Files.createDirectories(root.resolve("crlite/compat"))
            Files.write(root.resolve("store.version"), "2".encodeToByteArray())
            Files.write(root.resolve("crlite/compat/current"), byteArrayOf(1))
            val before = tree(root)
            val runtime = runtime(DirectoryStorage(root))
            runtime.start()
            assertTrue(runtime.storageFallback)
            assertTrue(warned(WarningCode.STORE_NEWER_LAYOUT), "${recording.messages}")
            assertTrue(runtime.state().storageFallback)
            assertEquals(listOf(WarningCode.STORE_NEWER_LAYOUT), runtime.state().warnings.map { it.code })
            assertEquals("$ts/${delta.id}", runtime.crlite().generationId, "the seed is live, in memory")
            assertEquals(before, tree(root))
            assertFalse(locked(root))
            runtime.closeStore()
        }

    @Test
    fun `data-path (e) a lock another holder has runs in memory with STORE_LOCKED, never tried again`() =
        withRoot { root ->
            val runtime = runtime(DirectoryStorage(root, lockWaitMillis = 0))
            DirectoryStorage(root).lock().use { runtime.start() }
            assertTrue(runtime.storageFallback)
            assertTrue(warned(WarningCode.STORE_LOCKED), "${recording.messages}")
            // On the state (spec §4): the fallback, and STORE_LOCKED with the logged text, no dataset.
            val locked = runtime.state().warnings.single()
            assertEquals(WarningCode.STORE_LOCKED, locked.code)
            assertEquals(null, locked.dataset)
            assertTrue(runtime.state().storageFallback)
            assertTrue(runtime.crlite().generationId != null, "the seed is live, in memory")
            // The holder has gone; a second openStore() (a start() retried) keeps the in-memory store.
            runtime.openStore()
            runtime.closeStore()
            runtime.openStore()
            assertTrue(runtime.storageFallback)
            assertEquals(emptyMap(), tree(root), "nothing written")
            assertFalse(locked(root))
        }

    @Test
    fun `data-path (e) closeStore releases the lock and the registry, so a start retried opens the store again`() =
        withRoot { root ->
            val runtime = runtime(DirectoryStorage(root, lockWaitMillis = 0))
            runtime.openStore()
            assertFailsWith<IllegalStateException> { runtime.openStore() }
            val other = runtime(DirectoryStorage(root, lockWaitMillis = 0))
            assertFailsWith<IllegalStateException> { other.openStore() }
            runtime.closeStore()
            runtime.closeStore()
            assertFalse(locked(root))
            runtime.openStore()
            assertTrue(locked(root))
            assertFalse(runtime.storageFallback)
            runtime.closeStore()
            other.openStore()
            other.closeStore()
        }

    @Test
    @Timeout(60)
    fun `data-path (e) an empty directory starts with no store failure, and the seed installs into it`() =
        withRoot { root ->
            Files.createDirectories(root)
            val runtime = runtime(DirectoryStorage(root))
            runtime.start()
            assertFalse(runtime.storageFallback)
            assertEquals(emptyList(), runtime.state().warnings)
            assertFalse(recording.messages.any { "store failures" in it.second }, "${recording.messages}")
            assertEquals("$ts/${delta.id}", runtime.crlite().generationId)
            assertEquals("1", tree(root)["store.version"]?.toByteArray()?.decodeToString())
            runtime.closeStore()
        }

    @Test
    @Timeout(60)
    fun `data-path (e) an instance on the ownership fallback stays in memory after its directory is chowned`() =
        withRoot { root ->
            Assumptions.assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"), "POSIX")
            // Before the chown a probe file's uid is not the directories' uid; after it, every uid is the same.
            var chowned = false
            val owner = { p: Path -> if (chowned || DirectoryStorage.TEMP.matches(p.fileName.toString())) 1 else 0 }
            val runtime = runtime(DirectoryStorage(root, owner = owner))
            runtime.start()
            assertTrue(runtime.storageFallback)
            assertTrue(warned(WarningCode.STORE_UNREADABLE), "${recording.messages}")
            assertEquals("$ts/${delta.id}", runtime.crlite().generationId, "the seed is live, in memory")
            chowned = true
            // A start retried keeps the in-memory store for the life of the instance.
            runtime.openStore()
            assertTrue(runtime.storageFallback)
            assertTrue(runtime.state().storageFallback)
            assertEquals(emptyMap(), tree(root), "nothing written")
            runtime.closeStore()
            // A new instance, as after the process restarts, owns the directory.
            val restarted = runtime(DirectoryStorage(root, owner = owner))
            restarted.start()
            assertFalse(restarted.storageFallback)
            assertTrue("store.version" in tree(root))
            restarted.closeStore()
        }
}
