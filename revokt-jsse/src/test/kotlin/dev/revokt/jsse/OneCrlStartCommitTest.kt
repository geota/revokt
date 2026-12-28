// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.engine.store.StorageBackend
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `start()`'s seed attempt against a backend that holds one call (#567, PR #580 review round 3): the header's result is
 * published before the store probes, so a setter racing a held probe sees it; and a real `close()` during the `ONECRL`
 * part's first durable write lets the admitted commit finish as a unit, `close()` waiting for startup to leave.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class OneCrlStartCommitTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun release() {
        opened.forEach { it.close() }
    }

    /** A map store whose first call that [holds] names blocks, after [entered], until [release]. */
    private class Held(
        val files: MutableMap<String, ByteArray> = ConcurrentHashMap(),
    ) : StorageBackend {
        @Volatile var holds: (String) -> Boolean = { false }

        @Volatile var heldRead = false

        /** The `onecrl/all/` keys written, in order. */
        val oneCrlWrites: MutableList<String> = java.util.Collections.synchronizedList(ArrayList())

        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        private val used = AtomicBoolean()

        private fun hold(name: String) {
            if (holds(name) && used.compareAndSet(false, true)) {
                entered.countDown()
                if (!release.await(30, TimeUnit.SECONDS)) throw IOException("never released")
            }
        }

        override fun read(
            name: String,
            maxBytes: Long,
        ): ByteArray? {
            if (heldRead) hold(name)
            return files[name]?.copyOf()
        }

        override fun write(
            name: String,
            bytes: ByteArray,
        ) {
            if (name.startsWith("onecrl/all/")) oneCrlWrites += name
            if (!heldRead) hold(name)
            files[name] = bytes.copyOf()
        }

        override fun delete(name: String) {
            files.remove(name)
        }

        override fun names(): Set<String> = files.keys.toSet()

        override fun lock(): AutoCloseable = AutoCloseable { }
    }

    private fun requiring(vararg required: Dataset): RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(required.toSet())
            .build()

    private fun revokt(
        backend: Held,
        seed: ByteArray,
        policy: RevoktPolicy,
    ): Revokt =
        TestSeed
            .soleSeed(ScriptedSeed({ seed }), CountingEngine())
            .policy(policy)
            .storage(RevoktStorage.of(backend))
            .build()
            .also { opened += it }

    @Test
    fun `a setter racing start()'s held CRLite pointer read already sees the seedFormat 1 header`() {
        // The sole-seed ENFORCE configuration for CRLITE over a seedFormat 1 seed: start() reads the header, then probes
        // CRLite's pointer, which the backend holds. A policy adding required ONECRL meanwhile has no local source.
        val backend = Held()
        backend.heldRead = true
        backend.holds = { it == "crlite/compat/current" }
        val revokt = revokt(backend, TestSeed.bytes, requiring(Dataset.CRLITE))
        val startFailure = AtomicReference<Throwable?>()
        val starter = thread(name = "held-start") { startFailure.set(runCatching { revokt.start() }.exceptionOrNull()) }
        try {
            assertTrue(backend.entered.await(30, TimeUnit.SECONDS), "the pointer read is held")
            val refused = runCatching { revokt.policy = requiring(Dataset.CRLITE, Dataset.ONECRL) }.exceptionOrNull()
            assertTrue(refused is IllegalStateException, "$refused")
            assertTrue(
                "${DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA}" in refused.message.orEmpty(),
                refused.message,
            )
        } finally {
            backend.release.countDown()
        }
        starter.join(30_000)
        assertNull(startFailure.get(), "the start goes on under the unchanged policy")
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
        assertEquals(setOf(Dataset.CRLITE), revokt.policy.requiredDatasets)
    }

    /**
     * A real `close()` while the `ONECRL` part's first durable write, the one [first] names, is held: that write was
     * admitted, so the rest of the part's commit follows and `start()` throws `closed` with it on disk; `close()` waits
     * for startup to leave, so the disk is complete when it returns.
     */
    private fun closeAtFirstWrite(
        backend: Held,
        first: (String) -> Boolean,
    ) {
        backend.holds = first
        val revokt = revokt(backend, TestSeed.bytes2, requiring(Dataset.ONECRL))
        val startFailure = AtomicReference<Throwable?>()
        val starter = thread(name = "held-start") { startFailure.set(runCatching { revokt.start() }.exceptionOrNull()) }
        val closer: Thread
        try {
            assertTrue(backend.entered.await(30, TimeUnit.SECONDS), "the first OneCRL write is held")
            closer = thread(name = "closer") { revokt.close() }
            awaitParked(closer)
            assertTrue(closer.isAlive, "close() waits for startup to leave")
        } finally {
            backend.release.countDown()
        }
        closer.join(30_000)
        assertFalse(closer.isAlive)
        // When close() returned the unit was on disk: it waited for the decode, which finished the admitted commit.
        assertNotNull(backend.files["onecrl/all/current"], "the OneCRL pointer")
        assertNotNull(backend.files["onecrl/all/updater.json"], "its updater.json, written with it")
        starter.join(30_000)
        val e = startFailure.get()
        assertTrue(e is IllegalStateException && e.message == "closed", "$e")
        assertEquals(RevoktLifecycle.CLOSED, revokt.lifecycleNow)
    }

    @Test
    fun `close() at the ONECRL generation file write lets the admitted commit finish`() {
        val backend = Held()
        closeAtFirstWrite(backend) {
            it.startsWith("onecrl/all/") && !it.endsWith("/current") &&
                !it.endsWith("/updater.json")
        }
        assertTrue(backend.oneCrlWrites.first().startsWith("onecrl/all/generations/"), "${backend.oneCrlWrites}")
        assertEquals(listOf("onecrl/all/current", "onecrl/all/updater.json"), backend.oneCrlWrites.drop(1))
        assertEquals(1, backend.files.keys.count { it.startsWith("onecrl/all/generations/") }, "the generation file")
    }

    @Test
    fun `close() at the ONECRL pointer write, its generation file already stored, lets the commit finish`() {
        // A first instance leaves the part's generation file stored; without its pointer and updater.json the next
        // start() decodes again, and its pointer is the commit's first actual write (the file is not rewritten).
        val files: MutableMap<String, ByteArray> = ConcurrentHashMap()
        revokt(Held(files), TestSeed.bytes2, requiring(Dataset.ONECRL)).also { it.start() }.close()
        val generation = files.keys.single { it.startsWith("onecrl/all/generations/") }
        files.remove("onecrl/all/current")
        files.remove("onecrl/all/updater.json")
        val stored = files.getValue(generation).copyOf()
        val backend = Held(files)
        closeAtFirstWrite(backend) { it == "onecrl/all/current" }
        assertEquals(
            listOf("onecrl/all/current", "onecrl/all/updater.json"),
            backend.oneCrlWrites.toList(),
            "current is the first OneCRL write: the stored file is not rewritten",
        )
        assertTrue(stored.contentEquals(backend.files[generation]), "the stored generation file, unchanged")
    }
}
