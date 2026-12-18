// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import java.io.ByteArrayInputStream
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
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
}
