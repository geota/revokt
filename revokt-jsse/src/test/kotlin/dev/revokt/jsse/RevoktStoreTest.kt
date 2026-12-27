// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.FetchResponse
import dev.revokt.JvmStorage
import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.RevoktStorage
import dev.revokt.WarningCode
import dev.revokt.engine.store.StorageBackend
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.nio.file.Files
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.TimeSource

/**
 * Where `start()` and `close()` open and release the store (spec §3, §5.1, §6.5), through the builder's `storage`: the
 * registry and the lock before the seed's header, held to `close()` and released there after the loader has
 * stopped and before `engine.close()`, released by a `start()` that throws, a second instance on one store refused, and
 * a lock that fails running the instance in memory, an explicit `inMemory()` registered on its instance, and
 * `JvmStorage.directory(…)` held from `start()` to `close()`. The directory store's own rules and `store.version` are
 * revokt-engine's (`StoreOpenTest`, `CrliteRuntimeStoreTest`); the recording store here is [Tracked].
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktStoreTest {
    private val events: MutableList<String> = Collections.synchronizedList(ArrayList())
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun closeAll() {
        opened.forEach { it.close() }
    }

    /** A map of keys, the in-memory store's contract without its key checks: revokt-engine's own is internal. */
    private class MapBackend : StorageBackend {
        private val files = ConcurrentHashMap<String, ByteArray>()

        override fun read(
            name: String,
            maxBytes: Long,
        ): ByteArray? = files[name]?.copyOf()

        override fun write(
            name: String,
            bytes: ByteArray,
        ) {
            files[name] = bytes.copyOf()
        }

        override fun delete(name: String) {
            files.remove(name)
        }

        override fun names(): Set<String> = files.keys.toSet()

        override fun lock(): AutoCloseable = AutoCloseable { }
    }

    /** An in-memory store with [id] as its identity, whose lock records each take and release in [events]. */
    private inner class Tracked(
        private val id: Any?,
        private val failLock: Throwable? = null,
        val inner: StorageBackend = MapBackend(),
    ) : StorageBackend by inner {
        @Volatile var held = 0
        var onRelease: () -> Unit = {}

        override fun identity(): Any? = id.also { events += "identity" }

        override fun lock(): AutoCloseable {
            events += "lock"
            failLock?.let { throw it }
            held++
            return AutoCloseable {
                onRelease()
                held--
                events += "release"
            }
        }
    }

    private fun build(
        storage: StorageBackend,
        seed: ScriptedSeed = ScriptedSeed({ headerSeed() }) { events += "seed" },
        engine: StubEngine = StubEngine(),
        logger: RevoktLogger? = null,
        timeSource: TimeSource? = null,
    ): Revokt =
        bare()
            .seed(seed.source)
            .enforcement(Enforcement.OBSERVE)
            .also {
                it.storage = RevoktStorage.of(storage)
                if (logger != null) it.logger = logger
                if (timeSource != null) it.timeSource = timeSource
            }.revocationEngine(engine)
            .build()
            .also { opened += it }

    private fun loaderThreads(revokt: Revokt): List<Thread> =
        Thread.getAllStackTraces().keys.filter { it.name == "revokt-loader-${revokt.config.sequence}" }

    @Test
    fun `data-path (e) start locks before the seed's header, close releases after the loader and before the engine`() {
        val storage = Tracked("a")
        val engine = StubEngine()
        val revokt = build(storage, engine = engine)
        val atRelease = ArrayList<String>()
        storage.onRelease = {
            atRelease += "engine closes ${engine.closes}"
            atRelease += "loader threads ${loaderThreads(revokt).size}"
        }
        revokt.start()
        assertEquals(listOf("identity", "lock", "seed"), events.take(3))
        assertEquals(1, storage.held)
        revokt.close()
        assertEquals(0, storage.held)
        assertEquals(listOf("engine closes 0", "loader threads 0"), atRelease)
        assertEquals(1, engine.closes)
        revokt.close()
        assertEquals(1, events.count { it == "release" }, "released once")
    }

    @Test
    fun `data-path (e) a start that throws once its loader runs leaves the store to it, close releases it after`() {
        val storage = Tracked("e")
        val throwing =
            object : TimeSource {
                override fun markNow(): TimeSource.Monotonic.ValueTimeMark = throw StackOverflowError()
            }
        val revokt = build(storage, timeSource = throwing)
        val atRelease = ArrayList<Int>()
        storage.onRelease = { atRelease += loaderThreads(revokt).size }
        assertFailsWith<StackOverflowError> { revokt.start() }
        assertEquals(1, storage.held, "held while the loader may write")
        assertEquals(1, loaderThreads(revokt).size)
        // A retry leaves the loader's store alone: it throws, holding the store as before.
        assertFailsWith<IllegalStateException> { revokt.start() }
        assertEquals(1, storage.held)
        revokt.close()
        assertEquals(0, storage.held)
        assertEquals(listOf(0), atRelease, "released once the loader is gone")
    }

    @Test
    fun `data-path (e) a start that throws after the store step releases it, and a retry takes it again`() {
        val storage = Tracked("b")
        val revokt = build(storage, ScriptedSeed({ headerSeed(channel = "DEFAULT") }))
        repeat(2) {
            val e = assertFailsWith<IllegalStateException> { revokt.start() }
            assertTrue(e.message.orEmpty().startsWith("SEED_CHANNEL_MISMATCH"), e.message)
            assertEquals(0, storage.held)
            assertTrue(loaderThreads(revokt).isEmpty(), "still CREATED")
        }
        assertEquals(listOf("identity", "lock", "release", "identity", "lock", "release"), events)
        // Deregistered too: another instance on the same store starts.
        build(Tracked("b")).start()
    }

    @Test
    fun `data-path (e) a second instance on one store throws at start, takes no lock, starts once the first closes`() {
        val first = build(Tracked("c"))
        first.start()
        val storage = Tracked("c")
        val second = build(storage)
        events.clear()
        val e = assertFailsWith<IllegalStateException> { second.start() }
        assertTrue("another Revokt in this process" in e.message.orEmpty(), e.message)
        assertEquals(listOf("identity"), events, "no lock taken")
        first.close()
        second.start()
        assertEquals(1, storage.held)
    }

    @Test
    fun `a lock that fails runs the instance in memory, with STORE_UNREADABLE logged, and start succeeds`() {
        val lines = Collections.synchronizedList(ArrayList<Pair<LogLevel, String>>())
        val storage = Tracked("d", failLock = IOException("no"))
        val revokt = build(storage, logger = { level, message, _ -> lines += level to message })
        revokt.start()
        assertTrue(lines.any { it.first == LogLevel.WARN && it.second.startsWith("STORE_UNREADABLE: ") }, "$lines")
        assertTrue(storage.inner.names().isEmpty(), "nothing written to the configured store")
        revokt.close()
        // Deregistered at the fallback: another instance on the same store starts.
        build(Tracked("d")).start()
    }

    @Test
    fun `NO_DATA_AT_FLIP reads STORE_UNREADABLE - no seed, the store unreadable and no data refuses the flip`() {
        val revokt =
            bare()
                .enforcement(Enforcement.OBSERVE)
                .remoteSettings(remoteSettings())
                .http {
                    FetchResponse
                        .Builder()
                        .status(503)
                        .body(ByteArray(0))
                        .build()
                }.also {
                    it.storage = RevoktStorage.of(Tracked("g", failLock = IOException("no")))
                    it.pollTimer = PollTimer { _, _, _ -> null }
                }.revocationEngine(StubEngine())
                .build()
                .also { opened += it }
        revokt.start()
        val state =
            runBlocking {
                withTimeout(10_000) {
                    revokt.state.first { s ->
                        s.dataStates.values.none { it.pending }
                    }
                }
            }
        assertEquals(
            listOf(WarningCode.STORE_UNREADABLE),
            state.warnings.map { it.code }.distinct(),
            "${state.warnings}",
        )
        val e = assertFailsWith<IllegalStateException> { revokt.enforcement = Enforcement.ENFORCE }
        assertTrue(DiagnosticCode.NO_DATA_AT_FLIP.name in e.message.orEmpty(), e.message)
        assertEquals(Enforcement.OBSERVE, revokt.enforcement)
    }

    /** A builder as [build]'s, with [storage] set through the public setter, Java's form. */
    private fun builder(storage: RevoktStorage?): Revokt.Builder =
        bare()
            .seed(ScriptedSeed({ headerSeed() }).source)
            .enforcement(Enforcement.OBSERVE)
            .also { if (storage != null) it.storage(storage) }

    @Test
    fun `data-path (e) an explicit inMemory is registered, so a second start on it throws until the first closes`() {
        val storage = RevoktStorage.inMemory()
        val first = builder(storage).build().also { opened += it }
        val second = builder(storage).build().also { opened += it }
        first.start()
        val e = assertFailsWith<IllegalStateException> { second.start() }
        assertTrue("another Revokt in this process" in e.message.orEmpty(), e.message)
        first.close()
        second.start()
        // Another inMemory() is another store.
        builder(RevoktStorage.inMemory()).build().also { opened += it }.start()
    }

    @Test
    fun `data-path (e) the default store is fresh at each build, so two builds from one builder both start`() {
        val builder = builder(null)
        val first = builder.build().also { opened += it }
        val second = builder.build().also { opened += it }
        first.start()
        second.start()
        assertTrue(first.config.storage !== second.config.storage)
        assertTrue(first.config.inMemoryStore && second.config.inMemoryStore)
    }

    @Test
    fun `data-path (e) a directory store is created and locked at start, and released at close`() {
        val dir = Files.createTempDirectory("revokt-store")
        try {
            val root = dir.resolve("revokt")
            val storage = JvmStorage.directory(root)
            val revokt = builder(storage).build().also { opened += it }
            assertFalse(Files.exists(root), "build() does no I/O")
            assertFalse(revokt.config.inMemoryStore)
            revokt.start()
            assertEquals("1", Files.readString(root.resolve("store.version")))
            val second = builder(JvmStorage.directory(dir.resolve("x/../revokt"))).build().also { opened += it }
            assertFailsWith<IllegalStateException> { second.start() }
            revokt.close()
            second.start()
            second.close()
        } finally {
            opened.forEach { it.close() }
            dir.toFile().deleteRecursively()
        }
    }
}
