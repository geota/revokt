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
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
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
    fun `close() without activate frees the handle and deletes the directory`() {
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
            assertFailsWith<IllegalStateException> { engine.activate(prepared) }
        }
    }

    @Test
    fun `activate frees the previous handle only after its in-flight queries drain`() {
        val parked = CountDownLatch(1)
        val release = CountDownLatch(1)
        engine().use { engine ->
            engine.activate(engine.prepare(generation("a")))
            val first = shim.handles.single()
            shim.answer = { call ->
                if (call.handle == first) {
                    parked.countDown()
                    check(release.await(10, TimeUnit.SECONDS))
                }
                UpkiResult.REVOCATION_REVOKED
            }
            val pool = Executors.newSingleThreadExecutor()
            try {
                val inFlight = pool.submit<CrliteQueryResult> { engine.query(query(sct(1, 1))) }
                assertTrue(parked.await(10, TimeUnit.SECONDS))
                engine.activate(engine.prepare(generation("b")))
                val second = shim.handles.last()
                // The new generation answers at once; the old handle is still held by the parked query.
                assertEquals(CrliteQueryResult.REVOKED, engine.query(query(sct(1, 1))))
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
        engine.activate(active)
        val pending = engine.prepare(generation("b"))
        engine.close()
        assertEquals(shim.handles.toSet(), shim.freed.toSet())
        assertEquals(CrliteQueryResult.ENGINE_ERROR, pending.query(query(sct(1, 1))))
        assertEquals(CrliteQueryResult.ENGINE_ERROR, active.query(query(sct(1, 1))))
        assertEquals(0, shim.checkCalls.get())
    }

    @Test
    fun `a superseded generation answers ENGINE_ERROR without reaching the shim`() {
        engine().use { engine ->
            val first = engine.prepare(generation("a"))
            engine.activate(first)
            engine.activate(engine.prepare(generation("b")))
            assertEquals(listOf(shim.handles.first()), shim.freed)
            assertEquals(CrliteQueryResult.ENGINE_ERROR, first.query(query(sct(1, 1))))
            assertEquals(0, shim.checkCalls.get())
        }
    }

    @Test
    fun `a query whose generation is swapped out before it enters the handle reads the new one`() {
        lateinit var engine: UpkiRevocationEngine
        lateinit var next: dev.revokt.PreparedGeneration
        val swapped = AtomicBoolean(false)
        // Between the query's read of the live generation and its entry into that handle, activate() swaps in the
        // next one and frees the one the query read: the query must not enter it, and answers from the new one.
        engine =
            UpkiRevocationEngine(shim, work, 1_000) {
                if (swapped.compareAndSet(false, true)) engine.activate(next)
            }
        engine.use {
            engine.activate(engine.prepare(generation("a")))
            next = engine.prepare(generation("b"))
            val (first, second) = shim.handles
            shim.answer = { UpkiResult.REVOCATION_REVOKED }
            assertEquals(CrliteQueryResult.REVOKED, engine.query(query(sct(1, 1))))
            assertTrue(swapped.get())
            assertEquals(listOf(first), shim.freed)
            assertEquals(listOf(second), shim.checks.map { it.handle })
            assertEquals(1, shim.checkCalls.get())
        }
    }

    @Test
    fun `activate with nothing in flight frees the previous handle at once`() {
        engine().use { engine ->
            engine.activate(engine.prepare(generation("a")))
            engine.activate(engine.prepare(generation("b")))
            assertEquals(listOf(shim.handles.first()), shim.freed)
            assertEquals(1, dirs().size)
            assertEquals("UpkiRevocationEngine(live=b)", engine.toString())
        }
    }

    @Test
    fun `precedence - no generation is NO_DATA, empty scts reach upki, after close() ENGINE_ERROR`() {
        val engine = engine()
        assertEquals(CrliteQueryResult.NO_DATA, engine.query(query(sct(1, 1))))
        assertEquals(0, shim.checks.size)
        engine.activate(engine.prepare(generation()))
        // An empty SCT list is passed through; upki answers NOT_COVERED (spec §3.2: one class with NO_SCTS).
        assertEquals(CrliteQueryResult.NOT_COVERED, engine.query(query()))
        val call = shim.checks.single()
        assertEquals(emptyList(), call.scts)
        assertContentEquals(byteArrayOf(1, 2, 3), call.serial)
        assertContentEquals(ByteArray(32) { 7 }, call.issuerSpkiHash)
        engine.close()
        assertEquals(CrliteQueryResult.ENGINE_ERROR, engine.query(query(sct(1, 1))))
        assertEquals(1, shim.checks.size)
    }

    @Test
    fun `the query passes every SCT unchanged`() {
        engine().use { engine ->
            engine.activate(engine.prepare(generation()))
            engine.query(query(sct(1, 5), sct(2, -1)))
            val scts = shim.checks.single().scts
            assertEquals(listOf(5L, -1L), scts.map { it.timestampMillis })
            assertContentEquals(ByteArray(32) { 2 }, scts[1].logId)
        }
    }

    @Test
    fun `clear() drops the live generation, frees it, and queries are NO_DATA`() {
        engine().use { engine ->
            engine.activate(engine.prepare(generation()))
            engine.clear()
            assertEquals(shim.handles, shim.freed)
            assertEquals(emptyList(), dirs())
            assertEquals(CrliteQueryResult.NO_DATA, engine.query(query(sct(1, 1))))
            assertNull(engine.coverageEndMillis)
        }
    }

    @Test
    fun `close() frees the live and every prepared handle, deletes the directories, and is idempotent`() {
        val engine = engine()
        engine.activate(engine.prepare(generation("a")))
        val pending = engine.prepare(generation("b"))
        engine.close()
        assertEquals(shim.handles.toSet(), shim.freed.toSet())
        assertEquals(emptyList(), dirs())
        engine.close()
        assertEquals(2, shim.freed.size)
        pending.close()
        assertEquals(2, shim.freed.size)
        assertFailsWith<IllegalStateException> { engine.prepare(generation()) }
        assertFailsWith<IllegalStateException> { engine.activate(pending) }
    }

    @Test
    fun `close() waits for an in-flight query at most the drain limit, which then answers ENGINE_ERROR`() {
        val parked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val engine = engine(drainMillis = 50)
        engine.activate(engine.prepare(generation()))
        shim.answer = {
            parked.countDown()
            check(release.await(10, TimeUnit.SECONDS))
            UpkiResult.REVOCATION_NOT_REVOKED
        }
        val pool = Executors.newSingleThreadExecutor()
        try {
            val inFlight = pool.submit<CrliteQueryResult> { engine.query(query(sct(1, 1))) }
            assertTrue(parked.await(10, TimeUnit.SECONDS))
            engine.close()
            // The handle is still held by the late query: freed when it leaves.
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
        engine.activate(engine.prepare(generation("a")))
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
            assertNull(engine.coverageEndMillis)
        }
    }

    @Test
    fun `prepare refuses a format the engine does not read, and a generation from another engine is refused`() {
        engine().use { engine ->
            assertEquals(setOf(FilterFormat.V3, FilterFormat.V4), engine.formats)
            KotlinRevocationEngine().use { other ->
                val foreign = other.prepare(generation())
                assertFailsWith<IllegalArgumentException> { engine.activate(foreign) }
            }
            val prepared = engine.prepare(generation())
            engine.activate(prepared)
            assertFailsWith<IllegalStateException> { engine.activate(prepared) }
        }
    }

    @Test
    fun `coverageEndMillis is the index's latest high, as the Kotlin engine reads it`() {
        for (path in listOf(UpkiFixtures.SYNTHETIC_V3, UpkiFixtures.SYNTHETIC_V4)) {
            val files: GenerationFiles = generation(path = path)
            val expected =
                KotlinRevocationEngine().use { kotlin ->
                    kotlin.install(files).let { kotlin.coverageEndMillis }
                }
            engine().use { engine ->
                assertNull(engine.coverageEndMillis)
                val prepared = engine.prepare(files)
                assertEquals(expected, prepared.coverageEndMillis, path)
                assertNull(engine.coverageEndMillis, "not live yet")
                engine.activate(prepared)
                assertEquals(expected, engine.coverageEndMillis, path)
                assertNotEquals(null, engine.coverageEndMillis)
            }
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
