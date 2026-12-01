// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.content.Context
import android.content.ContextWrapper
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.WarningCode
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import org.junit.Rule as JUnitRule

/**
 * `AndroidStorage` (spec §3, §6.5), the `AndroidStorageTest` row of test-plan.md "0.3 Android, OkHttp and Ktor rows"
 * [Robolectric]: storage directories may run here (CONTRIBUTING §6). Each factory is observed through a started
 * instance, the only place a store touches its directory.
 */
@RunWith(RobolectricTestRunner::class)
class AndroidStorageTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    private val context: Context = RuntimeEnvironment.getApplication()
    private val opened = ArrayList<Revokt>()

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    /** No seed and no fetching source, so no channel and no required dataset; on [storage]. */
    private fun builder(storage: RevoktStorage): Revokt.Builder =
        Revokt
            .builder()
            .seed(SeedSource.none())
            .policy(
                RevoktPolicy.DEFAULT
                    .newBuilder()
                    .requiredDatasets(emptySet())
                    .build(),
            ).storage(storage)

    /** [builder] built and started on [storage]. */
    private fun start(storage: RevoktStorage): Revokt =
        builder(storage)
            .build()
            .also { opened += it }
            .also { it.start() }

    @Test
    fun `AndroidStorage noBackup opens its directory under noBackupFilesDir, owner-only, and holds it`() {
        val root = File(context.noBackupFilesDir, "revokt")
        assertFalse("the factory does no store I/O", root.exists())
        val storage = AndroidStorage.noBackup(context, "revokt")
        assertFalse(root.exists())
        val revokt = start(storage)
        assertFalse(revokt.state.value.storageFallback)
        assertEquals(emptyList<Any>(), revokt.state.value.warnings)
        assertEquals("1", File(root, "store.version").readText())
        assertTrue(File(root, ".lock").isFile)
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(root.toPath())))
        // One storage serves one started instance (spec §3): the same directory again throws at start().
        val second =
            builder(AndroidStorage.noBackup(context, "revokt"))
                .build()
        opened += second
        assertThrows(IllegalStateException::class.java) { second.start() }
    }

    @Test
    fun `AndroidStorage deviceProtected opens its directory in device-protected storage, apart from noBackup`() {
        val deviceDir = context.createDeviceProtectedStorageContext().noBackupFilesDir
        assertTrue(
            "$deviceDir is not ${context.noBackupFilesDir}",
            deviceDir.canonicalFile != context.noBackupFilesDir.canonicalFile,
        )
        val revokt = start(AndroidStorage.deviceProtected(context, "revokt"))
        assertFalse(revokt.state.value.storageFallback)
        assertEquals("1", File(deviceDir, "revokt/store.version").readText())
        assertFalse(File(context.noBackupFilesDir, "revokt").exists())
        // A second store beside it in noBackup is another directory, so both start.
        assertFalse(start(AndroidStorage.noBackup(context, "revokt")).state.value.storageFallback)
    }

    @Test
    fun `data-path (e) under AndroidStorage a higher store version is rebuilt from the seed with STORE_NEWER_LAYOUT`() {
        for ((name, storage, dir) in listOf(
            Triple("noBackup", AndroidStorage::noBackup, context.noBackupFilesDir),
            Triple(
                "deviceProtected",
                AndroidStorage::deviceProtected,
                context.createDeviceProtectedStorageContext().noBackupFilesDir,
            ),
        )) {
            val root = File(dir, "newer")
            File(root, "crlite/compat").mkdirs()
            File(root, "store.version").writeText("7")
            File(root, "crlite/compat/current").writeBytes(byteArrayOf(1))
            val revokt = start(storage(context, "newer"))
            val state = revokt.state.value
            // REBUILD, not IN_MEMORY: the store is kept and rebuilt (here from no seed), never left for memory.
            assertFalse(name, state.storageFallback)
            assertEquals(name, listOf(WarningCode.STORE_NEWER_LAYOUT), state.warnings.map { it.code })
            assertEquals(name, "1", File(root, "store.version").readText())
            assertFalse(name, File(root, "crlite").exists())
            revokt.close()
        }
    }

    @Test
    fun `AndroidStorage under STRICT ownership a group-writable directory runs in memory with STORE_UNREADABLE`() {
        for ((factory, dir) in listOf(
            AndroidStorage::noBackup to context.noBackupFilesDir,
            AndroidStorage::deviceProtected to context.createDeviceProtectedStorageContext().noBackupFilesDir,
        )) {
            val root = File(dir, "shared")
            assertTrue(root.mkdirs())
            Files.setPosixFilePermissions(root.toPath(), PosixFilePermissions.fromString("rwxrwx---"))
            val state = start(factory(context, "shared")).state.value
            assertTrue("$factory", state.storageFallback)
            assertEquals("$factory", listOf(WarningCode.STORE_UNREADABLE), state.warnings.map { it.code })
            assertEquals("$factory", listOf<String>(), root.list()!!.toList())
        }
    }

    /** The application context, recording each directory lookup; [failing] makes a lookup throw, as before unlock. */
    private class Recording(
        base: Context,
    ) : ContextWrapper(base) {
        val lookups = ArrayList<String>()
        var failing = false

        override fun getApplicationContext(): Context = this

        override fun getNoBackupFilesDir(): File {
            lookups += "noBackupFilesDir"
            check(!failing) { "credential-encrypted storage is locked" }
            return super.getNoBackupFilesDir()
        }

        override fun createDeviceProtectedStorageContext(): Context {
            lookups += "createDeviceProtectedStorageContext"
            check(!failing) { "credential-encrypted storage is locked" }
            return super.createDeviceProtectedStorageContext()
        }
    }

    @Test
    fun `data-path (h) AndroidStorage factories and build() look up no directory, start() does once`() {
        // The (h) StrictMode row's Robolectric half: Robolectric reports no disk read to StrictMode, so the test
        // records the lookups that read the disk instead (`noBackupFilesDir` stats and creates its directory).
        for (factory in listOf(AndroidStorage::noBackup, AndroidStorage::deviceProtected)) {
            val recording = Recording(context)
            val revokt =
                builder(factory(recording, "wired"))
                    .build()
                    .also { opened += it }
            assertEquals("$factory", emptyList<String>(), recording.lookups)
            revokt.start()
            assertFalse(revokt.state.value.storageFallback)
            val lookedUp = recording.lookups.toList()
            assertEquals("$factory: $lookedUp", 1, lookedUp.size)
            revokt.close()
        }
    }

    @Test
    fun `data-path (e) an AndroidStorage lookup that throws at start() runs in memory with STORE_UNREADABLE`() {
        for (factory in listOf(AndroidStorage::noBackup, AndroidStorage::deviceProtected)) {
            val recording = Recording(context).apply { failing = true }
            val state = start(factory(recording, "locked")).state.value
            assertTrue("$factory", state.storageFallback)
            assertEquals("$factory", listOf(WarningCode.STORE_UNREADABLE), state.warnings.map { it.code })
        }
    }

    @Test
    fun `AndroidStorage a name that is not one path segment throws IllegalArgumentException, looking nothing up`() {
        for (factory in listOf(AndroidStorage::noBackup, AndroidStorage::deviceProtected)) {
            val recording = Recording(context)
            for (name in listOf("", ".", "..", "/", "a/b", "/abs", "../up", "a/..", "a/")) {
                val e =
                    assertThrows("$factory '$name'", IllegalArgumentException::class.java) { factory(recording, name) }
                assertTrue(e.message, e.message!!.startsWith("AndroidStorage name must be one non-empty path segment"))
            }
            assertEquals("$factory", emptyList<String>(), recording.lookups)
        }
        // A segment that only starts or ends with dots is a name like any other.
        for (name in listOf("..a", "a..", ".revokt", "a.b")) {
            val revokt = start(AndroidStorage.noBackup(context, name))
            assertFalse(name, revokt.state.value.storageFallback)
            assertTrue(name, File(context.noBackupFilesDir, "$name/store.version").isFile)
            revokt.close()
        }
    }
}
