// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.CrliteQueryResult
import dev.revokt.FilterFormat
import dev.revokt.GenerationFiles
import dev.revokt.KotlinRevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.c2sp.C2spIndex
import dev.revokt.engine.c2sp.Window
import dev.revokt.upki.UpkiFixtures.generation
import dev.revokt.upki.UpkiFixtures.query
import dev.revokt.upki.UpkiFixtures.sct
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** test-plan.md §9.3's lifecycle and the §3.2 query precedence, over a stub shim (#132). */
class UpkiEngineLifecycleTest {
    @TempDir lateinit var work: Path

    private val shim = StubShim()

    @AfterEach
    fun noShimMisuse() = shim.assertNoViolations()

    private fun engine(drainMillis: Long = 1_000) = UpkiRevocationEngine(shim, work, drainMillis)

    private fun dirs(): List<Path> = work.listDirectoryEntries().sorted()

    @Test
    fun `prepare writes the files verbatim into a fresh directory and a config whose cache-dir is it`() {
        engine().use { engine ->
            val files = generation()
            engine.prepare(files).use {
                val dir = dirs().single()
                val cache = dir.resolve("revocation")
                assertEquals(files.names, cache.listDirectoryEntries().map { it.name }.toSet())
                for (name in files.names) {
                    assertContentEquals(
                        files.bytes(name),
                        Files.readAllBytes(cache.resolve(name)),
                        name,
                    )
                }
                val (config, toml) = shim.opened.single()
                assertEquals(dir.resolve("config.toml"), config)
                assertEquals(
                    "cache-dir = ${UpkiRevocationEngine.tomlString(dir.toString())}\n\n" +
                        "[revocation]\nfetch-url = \"https://upki.rustls.dev/revocation/\"\n",
                    toml,
                )
                // A second prepare gets its own directory and handle.
                engine.prepare(files).use {
                    assertEquals(2, dirs().size)
                    assertEquals(2, shim.handles.toSet().size)
                }
            }
        }
    }

    @Test
    fun `close() of a prepared generation frees the handle and deletes the directory`() {
        engine().use { engine ->
            val prepared = engine.prepare(generation())
            assertEquals(1, dirs().size)
            prepared.close()
            assertEquals(shim.handles, shim.freed)
            assertEquals(emptyList(), dirs())
            // Discarded: it answers ENGINE_ERROR without reaching the shim, and close() again is a no-op.
            assertEquals(CrliteQueryResult.ENGINE_ERROR, prepared.query(query(sct(1, 1))))
            prepared.close()
            assertEquals(0, shim.checkCalls.get())
        }
    }

    @Test
    fun `a discarded generation's handle is freed only after its in-flight query leaves, the others' stay`() {
        val parked = CountDownLatch(1)
        val release = CountDownLatch(1)
        engine().use { engine ->
            val a = engine.prepare(generation("a"))
            val b = engine.prepare(generation("b"))
            val (first, second) = shim.handles
            shim.answer = { call ->
                if (call.handle == first) {
                    parked.countDown()
                    check(release.await(10, TimeUnit.SECONDS))
                }
                UpkiResult.REVOCATION_REVOKED
            }
            val pool = Executors.newSingleThreadExecutor()
            try {
                val inFlight = pool.submit<CrliteQueryResult> { a.query(query(sct(1, 1))) }
                assertTrue(parked.await(10, TimeUnit.SECONDS))
                a.close()
                assertEquals(CrliteQueryResult.REVOKED, b.query(query(sct(1, 1))))
                assertEquals(second, shim.checks.last().handle)
                assertEquals(emptyList(), shim.freed)
                assertEquals(2, dirs().size)
                release.countDown()
                assertEquals(CrliteQueryResult.REVOKED, inFlight.get(10, TimeUnit.SECONDS))
                assertEquals(listOf(first), shim.freed)
                assertEquals(1, dirs().size)
            } finally {
                release.countDown()
                pool.shutdownNow()
            }
        }
    }

    @Test
    fun `a generation released by the engine's close() answers ENGINE_ERROR without reaching the shim`() {
        val engine = engine()
        val active = engine.prepare(generation("a"))
        val pending = engine.prepare(generation("b"))
        engine.close()
        assertEquals(shim.handles.toSet(), shim.freed.toSet())
        assertEquals(CrliteQueryResult.ENGINE_ERROR, pending.query(query(sct(1, 1))))
        assertEquals(CrliteQueryResult.ENGINE_ERROR, active.query(query(sct(1, 1))))
        assertEquals(0, shim.checkCalls.get())
    }

    @Test
    fun `every generation not discarded keeps its handle and directory, answering, until close()`() {
        val engine = engine()
        val generations = listOf("a", "b", "c").map { engine.prepare(generation(it)) }
        shim.answer = { UpkiResult.REVOCATION_REVOKED }
        for ((prepared, handle) in generations.zip(shim.handles)) {
            assertEquals(CrliteQueryResult.REVOKED, prepared.query(query(sct(1, 1))))
            assertEquals(handle, shim.checks.last().handle, "its own handle")
        }
        assertEquals(emptyList(), shim.freed)
        assertEquals(3, dirs().size)
        engine.close()
        assertEquals(shim.handles.toSet(), shim.freed.toSet())
        assertEquals(emptyList(), dirs())
    }

    @Test
    fun `precedence - empty scts reach upki, after close() ENGINE_ERROR`() {
        val engine = engine()
        val prepared = engine.prepare(generation())
        // An empty SCT list is passed through; upki answers NOT_COVERED (spec §3.2: one class with NO_SCTS).
        assertEquals(CrliteQueryResult.NOT_COVERED, prepared.query(query()))
        val call = shim.checks.single()
        assertEquals(emptyList(), call.scts)
        assertContentEquals(byteArrayOf(1, 2, 3), call.serial)
        assertContentEquals(ByteArray(32) { 7 }, call.issuerSpkiHash)
        engine.close()
        assertEquals(CrliteQueryResult.ENGINE_ERROR, prepared.query(query(sct(1, 1))))
        assertEquals(1, shim.checks.size)
    }

    @Test
    fun `the query passes every SCT unchanged`() {
        engine().use { engine ->
            engine.prepare(generation()).query(query(sct(1, 5), sct(2, -1)))
            val scts = shim.checks.single().scts
            assertEquals(listOf(5L, -1L), scts.map { it.timestampMillis })
            assertContentEquals(ByteArray(32) { 2 }, scts[1].logId)
        }
    }

    @Test
    fun `close() frees every handle, deletes the directories, and is idempotent`() {
        val engine = engine()
        engine.prepare(generation("a"))
        val pending = engine.prepare(generation("b"))
        engine.close()
        assertEquals(shim.handles.toSet(), shim.freed.toSet())
        assertEquals(emptyList(), dirs())
        engine.close()
        assertEquals(2, shim.freed.size)
        pending.close()
        assertEquals(2, shim.freed.size)
        assertFailsWith<IllegalStateException> { engine.prepare(generation()) }
    }

    @Test
    fun `close() waits for a prepared generation's in-flight query, which keeps its answer and then frees`() {
        val parked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val engine = engine(drainMillis = 10_000)
        val prepared = engine.prepare(generation())
        shim.answer = {
            parked.countDown()
            check(release.await(10, TimeUnit.SECONDS))
            UpkiResult.REVOCATION_REVOKED
        }
        val pool = Executors.newSingleThreadExecutor()
        val closer = Thread { engine.close() }
        try {
            val inFlight = pool.submit<CrliteQueryResult> { prepared.query(query(sct(1, 1))) }
            assertTrue(parked.await(10, TimeUnit.SECONDS))
            closer.start()
            while (closer.state != Thread.State.TIMED_WAITING && closer.isAlive) Thread.onSpinWait()
            assertTrue(closer.isAlive, "close() waits while a prepared generation's query is in flight")
            // Refused once close() has started, without reaching the shim.
            assertEquals(CrliteQueryResult.ENGINE_ERROR, prepared.query(query(sct(1, 1))))
            assertEquals(1, shim.checkCalls.get())
            assertEquals(emptyList(), shim.freed)
            release.countDown()
            assertEquals(CrliteQueryResult.REVOKED, inFlight.get(10, TimeUnit.SECONDS))
            closer.join(10_000)
            assertFalse(closer.isAlive)
            assertEquals(shim.handles, shim.freed)
            assertEquals(emptyList(), dirs())
        } finally {
            release.countDown()
            pool.shutdownNow()
        }
    }

    @Test
    fun `a prepared generation's query that outlasts the drain answers ENGINE_ERROR and frees as it leaves`() {
        val parked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val engine = engine(drainMillis = 50)
        val prepared = engine.prepare(generation())
        shim.answer = {
            parked.countDown()
            check(release.await(10, TimeUnit.SECONDS))
            UpkiResult.REVOCATION_NOT_REVOKED
        }
        val pool = Executors.newSingleThreadExecutor()
        try {
            val inFlight = pool.submit<CrliteQueryResult> { prepared.query(query(sct(1, 1))) }
            assertTrue(parked.await(10, TimeUnit.SECONDS))
            engine.close()
            assertEquals(emptyList(), shim.freed)
            release.countDown()
            assertEquals(CrliteQueryResult.ENGINE_ERROR, inFlight.get(10, TimeUnit.SECONDS))
            assertEquals(shim.handles, shim.freed)
            assertEquals(emptyList(), dirs())
        } finally {
            release.countDown()
            pool.shutdownNow()
        }
    }

    @Test
    fun `close() releases every generation though each free throws, and throws the first, the rest suppressed`() {
        val engine = engine()
        engine.prepare(generation("a"))
        engine.prepare(generation("b"))
        engine.prepare(generation("c"))
        shim.onFree = { error("free of $it") }
        val e = assertFailsWith<IllegalStateException> { engine.close() }
        assertEquals(shim.handles.toSet(), shim.freed.toSet())
        assertEquals(shim.freed.map { "free of $it" }, (listOf<Throwable>(e) + e.suppressed).map { it.message })
        assertEquals(emptyList(), dirs())
        engine.close()
        assertEquals(3, shim.freed.size)
    }

    @Test
    fun `close() releases every generation and throws the first fatal error, whatever threw before it`() {
        val engine = engine()
        repeat(4) { engine.prepare(generation("g$it")) }
        val thrown = mutableListOf<Throwable>()
        shim.onFree = {
            // Nonfatal, fatal, fatal, nonfatal, in the order the frees run.
            val t = if (thrown.size in 1..2) OutOfMemoryError("free of $it") else IllegalStateException("free of $it")
            thrown += t
            throw t
        }
        val e = assertFailsWith<OutOfMemoryError> { engine.close() }
        assertSame(thrown[1], e)
        assertEquals(listOf(thrown[0], thrown[2], thrown[3]), e.suppressed.toList())
        assertEquals(shim.handles.toSet(), shim.freed.toSet())
        assertEquals(emptyList(), dirs())
    }

    @Test
    fun `a close() that can't allocate its failure list commits nothing, and the next one releases every generation`() {
        val oom = OutOfMemoryError("allocation")
        var calls = 0
        val engine =
            UpkiRevocationEngine(shim, work, 1_000) {
                if (calls++ != 1) throw oom
                UpkiRevocationEngine.Failures()
            }
        repeat(2) { engine.prepare(generation("g$it")) }
        assertSame(oom, assertFailsWith<OutOfMemoryError> { engine.close() })
        assertEquals(emptyList(), shim.freed.toList())
        engine.close()
        assertEquals(shim.handles.toSet(), shim.freed.toSet())
        assertEquals(emptyList(), dirs())
        engine.close()
        assertEquals(2, calls, "a closed engine allocates nothing")
    }

    @Test
    fun `close() releases every generation though recording a second throw runs out of memory, and throws that`() {
        val oom = OutOfMemoryError("addSuppressed")
        val engine =
            UpkiRevocationEngine(shim, work, 1_000) { UpkiRevocationEngine.Failures { _, _ -> throw oom } }
        repeat(4) { engine.prepare(generation("g$it")) }
        shim.onFree = { error("free of $it") }
        assertSame(oom, assertFailsWith<OutOfMemoryError> { engine.close() })
        assertEquals(shim.handles.toSet(), shim.freed.toSet())
    }

    /** What a query parked in upki's check across the engine's close() ends with, once the drain gave up on it. */
    private fun lateQuery(answer: () -> Int): Result<CrliteQueryResult> {
        val parked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val engine = engine(drainMillis = 50)
        val prepared = engine.prepare(generation())
        shim.answer = {
            parked.countDown()
            check(release.await(10, TimeUnit.SECONDS))
            answer()
        }
        val pool = Executors.newSingleThreadExecutor()
        try {
            val inFlight = pool.submit<Result<CrliteQueryResult>> { runCatching { prepared.query(query(sct(1, 1))) } }
            assertTrue(parked.await(10, TimeUnit.SECONDS))
            engine.close()
            assertFalse(shim.handles.last() in shim.freed, "left to the query")
            release.countDown()
            return inFlight.get(10, TimeUnit.SECONDS).also {
                assertEquals(shim.handles, shim.freed)
                assertEquals(emptyList(), dirs())
            }
        } finally {
            release.countDown()
            pool.shutdownNow()
        }
    }

    @Test
    fun `a late query whose deferred free throws answers ENGINE_ERROR, and only a fatal error leaves it`() {
        shim.onFree = { error("free") }
        assertEquals(CrliteQueryResult.ENGINE_ERROR, lateQuery { UpkiResult.REVOCATION_REVOKED }.getOrThrow())
        val fatalCheck = OutOfMemoryError("check")
        assertSame(fatalCheck, lateQuery { throw fatalCheck }.exceptionOrNull(), "never masked by the free's throw")
        val fatalFree = OutOfMemoryError("free")
        shim.onFree = { throw fatalFree }
        assertSame(fatalFree, lateQuery { UpkiResult.REVOCATION_REVOKED }.exceptionOrNull())
        assertSame(fatalFree, lateQuery { error("check") }.exceptionOrNull())
    }

    @Test
    fun `a query whose generation is discarded meanwhile keeps its answer when the deferred free throws`() {
        val parked = CountDownLatch(1)
        val release = CountDownLatch(1)
        shim.answer = {
            parked.countDown()
            check(release.await(10, TimeUnit.SECONDS))
            UpkiResult.REVOCATION_REVOKED
        }
        val pool = Executors.newSingleThreadExecutor()
        engine().use { engine ->
            try {
                val prepared = engine.prepare(generation())
                val inFlight = pool.submit<CrliteQueryResult> { prepared.query(query(sct(1, 1))) }
                assertTrue(parked.await(10, TimeUnit.SECONDS))
                prepared.close()
                assertEquals(emptyList(), shim.freed, "left to the query")
                shim.onFree = { error("free") }
                release.countDown()
                assertEquals(CrliteQueryResult.REVOKED, inFlight.get(10, TimeUnit.SECONDS))
                assertEquals(shim.handles, shim.freed)
                assertEquals(emptyList(), dirs())
            } finally {
                release.countDown()
                pool.shutdownNow()
            }
        }
    }

    @Test
    fun `deleteTree leaves behind what it cannot read, without throwing`() {
        val locked = Files.createDirectories(work.resolve("tree/locked"))
        Files.writeString(locked.resolve("f"), "f")
        val open = Files.getPosixFilePermissions(locked)
        Files.setPosixFilePermissions(locked, emptySet())
        try {
            UpkiRevocationEngine.deleteTree(work.resolve("tree"))
        } finally {
            if (Files.exists(locked)) Files.setPosixFilePermissions(locked, open)
        }
    }

    @Test
    fun `a refused config fails prepare and leaves no directory`() {
        shim.openCode = 32
        engine().use { engine ->
            val e = assertFailsWith<IllegalStateException> { engine.prepare(generation()) }
            assertTrue("32" in e.message.orEmpty(), e.message)
            assertEquals(emptyList(), dirs())
        }
    }

    @Test
    fun `the engine reads v3 and v4`() {
        engine().use { assertEquals(setOf(FilterFormat.V3, FilterFormat.V4), it.formats) }
    }

    @Test
    fun `coverageEndMillis is the index's latest high, as the Kotlin engine reads it`() {
        for (path in listOf(UpkiFixtures.SYNTHETIC_V3, UpkiFixtures.SYNTHETIC_V4)) {
            val files: GenerationFiles = generation(path = path)
            val expected =
                KotlinRevocationEngine().use { kotlin -> assertNotNull(kotlin.prepare(files).coverageEndMillis) }
            engine().use { assertEquals(expected, it.prepare(files).coverageEndMillis, path) }
        }
    }

    @Test
    fun `tomlString escapes quotes, backslashes and control characters`() {
        assertEquals("\"/a b/c\"", UpkiRevocationEngine.tomlString("/a b/c"))
        assertEquals("\"C:\\\\x\\\"y\\u0009\\u007f\"", UpkiRevocationEngine.tomlString("C:\\x\"y\t\u007f"))
        assertFalse(UpkiRevocationEngine.tomlString("\n").contains('\n'))
    }

    @Test
    fun `coverageEnd clamps an open-ended window, is null with no log, and refuses a malformed index`() {
        fun index(vararg windows: Window) =
            C2spIndex.write(
                C2spIndex.index(
                    windows.mapIndexed { i, w ->
                        "f$i" to
                            mapOf(ByteArray(32) { i.toByte() }.toByteString() to w)
                    },
                ),
            )
        assertEquals(
            Long.MAX_VALUE,
            UpkiRevocationEngine.coverageEnd(index(Window(0u, ULong.MAX_VALUE), Window(1u, 2u))),
        )
        assertEquals(Long.MAX_VALUE, UpkiRevocationEngine.coverageEnd(index(Window(0u, Long.MAX_VALUE.toULong() + 1u))))
        assertEquals(9L, UpkiRevocationEngine.coverageEnd(index(Window(1u, 9u), Window(1u, 2u))))
        assertNull(UpkiRevocationEngine.coverageEnd(index()))
        assertFailsWith<IllegalArgumentException> { UpkiRevocationEngine.coverageEnd(ByteArray(3)) }
    }
}
