// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.seed

import dev.revokt.Dataset
import dev.revokt.RevoktLimits
import dev.revokt.engine.generation.CrliteHandle
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.store.DirectoryStorage
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.OneCrlDatasetSync
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.channels.ClosedByInterruptException
import java.nio.file.Path
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * `close()`'s interrupt on the loader thread during the seed's `ONECRL` writes, over the directory backend, whose file
 * writes an interrupt fails: the unit is incomplete, so nothing is published by it, and the next start recovers from what
 * is on disk (spec §4, store.md; B179).
 */
internal class OneCrlSeedInterruptTest : OneCrlSeedFixture() {
    @TempDir lateinit var dir: Path

    /** What the write of the interrupted key threw. */
    private var thrown: Throwable? = null

    @AfterTest
    fun clearInterrupt() {
        Thread.interrupted()
    }

    /** The directory store, with close()'s signal and interrupt set just before the write of [key]. */
    private inner class Interrupting(
        private val key: String,
        val inner: DirectoryStorage = DirectoryStorage(dir),
    ) : StorageBackend by inner {
        var close: (() -> Unit)? = null

        override fun write(
            name: String,
            bytes: ByteArray,
        ) {
            if (name == key) {
                close?.let {
                    it()
                    Thread.currentThread().interrupt()
                }
            }
            try {
                inner.write(name, bytes)
            } catch (e: IOException) {
                if (thrown == null) thrown = e
                throw e
            }
        }
    }

    private fun onDisk() =
        OneCrlDatasetSync.layout(DirectoryStorage(dir), RevoktLimits.MAX_JSON_BYTES, RevoktLimits.MAX_CHANGESET_RECORDS)

    private fun CrliteRuntime.handle(): CrliteHandle? = snapshot.snapshot.crlite

    private fun newer() = Seed(ts = ts + hour, oneCrl = partAt(oneTs + hour))

    /** A new process over the same directory: it serves both parts of the newer seed. */
    private fun assertNextStartServesNewer() {
        Thread.interrupted()
        val scripted = Scripted(newer().bytes())
        backend = DirectoryStorage(dir)
        val next = runtime(scripted.source)
        next.startTask(next.startSeed(false, now + hour)) { now + hour }
        assertEquals("${ts + hour}/${delta.id}", next.handle()?.generationId)
        assertEquals("${oneTs + hour}", next.dataset(Dataset.ONECRL)?.generationId)
        assertIs<StoreRead.Found<*>>(onDisk().pointer())
    }

    @Test
    fun `an interrupt that fails a OneCRL write keeps the reset's old generations, and the next start recovers`() {
        for (key in listOf("onecrl/all/current", "onecrl/all/updater.json")) {
            thrown = null
            dir.toFile().listFiles()?.forEach { it.deleteRecursively() }
            val storage = Interrupting(key)
            val scripted = Scripted(seed2().bytes())
            backend = storage
            val runtime = runtime(scripted.source)
            start(runtime)
            val before = runtime.snapshot.snapshot
            assertNotNull(before.crlite, key)
            scripted.bytes = newer().bytes()
            storage.close = runtime::cancelSyncs
            val end = runtime.reset { now + hour }
            assertIs<ClosedByInterruptException>(thrown, key)
            assertIs<IllegalStateException>(end.failure, key)
            assertSame(before, runtime.snapshot.snapshot, "$key: both old generations stay")
            assertTrue(Thread.interrupted(), "$key: the interrupt is kept")
            val flipped = key.endsWith("updater.json")
            assertEquals(flipped, onDisk().pointer() is StoreRead.Found, "$key: what is left on disk")
            assertIs<StoreRead.Absent>(onDisk().updater(now + hour), key)
            assertNextStartServesNewer()
        }
    }

    @Test
    fun `an interrupt that fails a OneCRL write of the start task publishes no CRLite, and the next start recovers`() {
        val storage = Interrupting("onecrl/all/updater.json")
        backend = storage
        val runtime = runtime(newer())
        storage.close = runtime::cancelSyncs
        runtime.startTask(runtime.startSeed(false, now + hour)) { now + hour }
        assertIs<ClosedByInterruptException>(thrown)
        assertTrue(Thread.interrupted(), "the interrupt is kept")
        assertNull(runtime.handle())
        assertEquals("${oneTs + hour}", runtime.dataset(Dataset.ONECRL)?.generationId, "alone, in the closing instance")
        assertEquals(1, (runtime.engine as TestEngine).closed.size, "the candidate is discarded")
        assertIs<StoreRead.Found<*>>(onDisk().pointer(), "the pointer had landed")
        assertIs<StoreRead.Absent>(onDisk().updater(now + hour))
        assertNextStartServesNewer()
    }

    @Test
    fun `a OneCRL write that fails with no close() in sight still lets the reset commit`() {
        val scripted = Scripted(seed2().bytes())
        val runtime: CrliteRuntime = runtime(scripted.source)
        start(runtime)
        scripted.bytes = newer().bytes()
        storage.failWrite = { if (it == "onecrl/all/updater.json") IOException("disk full") else null }
        runtime.reset { now + hour }
        assertEquals("${ts + hour}/${delta.id}", runtime.handle()?.generationId)
        assertEquals("${oneTs + hour}", runtime.dataset(Dataset.ONECRL)?.generationId)
    }
}
