// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.engine.runtime.CrliteRuntime.SeedStep
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.UpdateFixtures
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import java.io.ByteArrayInputStream
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Rule (b)'s adoption at `start()` (store.md "Seed-load rule", #574): the adopted generation is served before anything is
 * written for it, so a refusal by the engine leaves the store as the start read it, whatever the seed does next.
 */
internal class CrliteRuntimeAdoptTest : SeedFixture() {
    private val now = ts + 2 * hour

    private fun runtime(
        seed: SeedSource,
        engine: TestEngine,
    ): CrliteRuntime =
        CrliteRuntime(
            seed = seed,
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

    private fun CrliteRuntime.served(): String? = snapshot.snapshot.datasets[Dataset.CRLITE]?.generationFile

    @Test
    fun `an adopted generation the engine refuses, then a late archive fault, leaves the store as the start read it`() {
        // Rule (b) adopts the newer generation, the engine refuses it, and the seed's install restages the archive's
        // attachments, a pass that faults. No pointer may name the refused generation, and no updater.json is written.
        val refused = installedAt(ts + hour)
        storage.inner.write(pointerKey, "{".encodeToByteArray())
        reset(keepStore = true)
        val before = contents()
        val engine = TestEngine()
        var faulting = false
        engine.onPrepare = {
            faulting = true
            error("refused")
        }
        val bytes = Seed().bytes()
        var opens = 0
        val source =
            SeedSource.of {
                opens++
                if (faulting) throw IOException("the disk went away") else ByteArrayInputStream(bytes)
            }
        val runtime = runtime(source, engine)
        runtime.startTask(runtime.startSeed(false, now)) { now }
        assertEquals(listOf("${ts + hour}/${delta.id}"), engine.prepared, "the adopted generation, served once")
        assertTrue(opens > 4, "the restaging pass was reached")
        assertEquals(before, contents(), "the store as the start read it, every key and byte")
        assertNull(runtime.served())
        assertTrue(refused in store.generationNames(), "kept")
        // The malformed pointer and the refused generation, once each.
        assertEquals(2, runtime.startStoreFailures)
    }

    @Test
    fun `a sole-seed start beside no pointer adopts and serves a newer stored generation, and does not throw`() {
        val newer = installedAt(ts + hour)
        storage.inner.delete(pointerKey)
        reset(keepStore = true)
        val engine = TestEngine()
        val bytes = Seed().bytes()
        val runtime = runtime(SeedSource.of { ByteArrayInputStream(bytes) }, engine)
        // No pointer, so start() decodes on the calling thread; rule (b) adopts, serving the generation it points to.
        assertFalse(runtime.startSeed(soleSeed = true, nowMillis = now), "nothing left for the start task to load")
        assertEquals(listOf("${ts + hour}/${delta.id}"), engine.prepared)
        assertEquals(newer, runtime.served())
        assertEquals(Pointer(newer, null), (store.pointer() as StoreRead.Found).value)
        assertFalse(runtime.storeReadUnresolved)
    }

    @Test
    fun `an older live whose malformed blob a late archive fault leaves repaired is served, the fault counted once`() {
        val older = installedAt(ts - hour)
        storage.inner.write("$root/blobs/${delta.hash}", byteArrayOf(1))
        reset(keepStore = true)
        val pointer = contents()[pointerKey]
        val updater = contents()[updaterKey]
        val bytes = Seed().bytes()
        var opens = 0
        // start()'s header check and the read take three opens; the commit gate's pass, the fourth, fails at its close.
        val source =
            SeedSource.of {
                if (opens++ < 3) {
                    ByteArrayInputStream(bytes)
                } else {
                    object : ByteArrayInputStream(bytes) {
                        override fun close(): Unit = throw IOException("the close failed")
                    }
                }
            }
        val runtime = runtime(source, TestEngine())
        runtime.startTask(runtime.startSeed(false, now)) { now }
        assertEquals(4, opens, "the commit gate's pass, and no other")
        assertEquals(older, runtime.served(), "the chain loads the generation the pointer already named")
        assertEquals(1, runtime.startStoreFailures, "the malformed blob, once")
        assertEquals(pointer, contents()[pointerKey])
        assertEquals(updater, contents()[updaterKey])
        assertEquals(setOf(older), store.generationNames())
    }

    @Test
    fun `a refused adoptee the old pointer names is not retried by the chain after a late archive fault`() {
        // A valid pointer {live: missing, previous: A}; A, newer than the seed, is the only candidate and the engine
        // refuses it; the seed's restaging pass then faults, so recovery falls back to the pointer, which names A.
        val a = installedAt(ts + hour)
        store.point(Pointer("e".repeat(64), a))
        reset(keepStore = true)
        val before = contents()
        val engine = TestEngine()
        var faulting = false
        engine.onPrepare = {
            faulting = true
            error("refused")
        }
        val bytes = Seed().bytes()
        val source =
            SeedSource.of { if (faulting) throw IOException("the disk went away") else ByteArrayInputStream(bytes) }
        val runtime = runtime(source, engine)
        runtime.startTask(runtime.startSeed(false, now)) { now }
        assertEquals(listOf("${ts + hour}/${delta.id}"), engine.prepared, "A once: not the chain's fallback")
        assertNull(runtime.served())
        assertEquals(before, contents())
    }

    @Test
    fun `close() while a sole-seed adoptee's prepare blocks activates nothing, writes nothing and scans no further`() {
        installedAt(ts + hour)
        installedAt(ts + 2 * hour)
        storage.inner.delete(pointerKey)
        reset(keepStore = true)
        val before = contents()
        val engine = TestEngine()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        engine.onPrepare = {
            entered.countDown()
            release.await()
        }
        val bytes = Seed().bytes()
        val runtime = runtime(SeedSource.of { ByteArrayInputStream(bytes) }, engine)
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = true))
        val closed = AtomicBoolean(false)
        val decoded = AtomicReference<Result<Boolean>>()
        val decode = thread { decoded.set(runCatching { runtime.decodeSeed(now) { closed.get() } }) }
        assertTrue(entered.await(10, TimeUnit.SECONDS), "prepare reached")
        // close(): the start's cancellation, seen at the commit boundary once prepare returns.
        closed.set(true)
        release.countDown()
        decode.join(10_000)
        assertFalse(decoded.get().getOrThrow(), "cancelled before activate: nothing live")
        assertEquals(listOf("${ts + 2 * hour}/${delta.id}"), engine.prepared, "the newest alone: no further scan")
        assertEquals(engine.prepared, engine.closed, "the prepared generation closed")
        assertNull(engine.live)
        assertNull(runtime.served())
        assertEquals(before, contents(), "nothing written")
    }

    @Test
    fun `a fatal error the start read latched ends the CRLite step before the chain falls back, and the task`() {
        // #589 review: the start attempt's latch. The seed's commit gate stages a new blob, whose write throws a fatal
        // error: the read latches it and the load ends. Without the latch the chain would fall back to the older live;
        // with it nothing more is loaded or served, and the start task ends with that same error and no first sync.
        val extra =
            Rec(
                "d2",
                true,
                delta.effectiveTimestamp + 1,
                "d2.filter.delta",
                UpdateFixtures.v4(listOf(UpdateFixtures.log(2) to (1L to 2L))),
                parent = full.id,
            )
        installedAt(ts - hour)
        reset(keepStore = true)
        val oom = OutOfMemoryError("injected: a staging write")
        storage.failWrite = { if (it.startsWith("$root/blobs/")) oom else null }
        try {
            val engine = TestEngine()
            val bytes = Seed(records = listOf(full, delta, extra)).bytes()
            val runtime = runtime(SeedSource.of { ByteArrayInputStream(bytes) }, engine)
            val end = runtime.startTaskWithSync(runtime.startSeed(false, now)) { now }
            assertSame(oom, end.fatal)
            assertNull(end.firstSync)
            assertEquals(emptyList(), engine.prepared, "no fallback to the older live")
            assertNull(runtime.served())
        } finally {
            storage.failWrite = { null }
        }
    }
}
