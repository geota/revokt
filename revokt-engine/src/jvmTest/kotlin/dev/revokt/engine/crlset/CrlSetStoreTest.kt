// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.ChromeCrlSet
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.SyncOutcome
import dev.revokt.engine.store.InMemoryStorage
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.PointerJson
import dev.revokt.engine.store.StoreRead
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * crlset.md "Install, rollback and the store", `CrlSetStoreTest` (test-plan "M2 CRLSet rows"): the CRX as the generation
 * file under `crlset/<cohort>/`, Load's verify and parse at a restart, the recovery chain past a damaged file, prune and
 * the cohort's own state.
 */
class CrlSetStoreTest {
    private val now = CrlSetFixture.NOW

    @Test
    fun `an install writes the CRX as crlset-cohort-generations-sha256 and the pointer`() {
        val f = CrlSetFixture()
        val crx = CrlSetFixture.crx(100)
        f.serve(crx)
        assertEquals(SyncOutcome.INSTALLED, f.sync().result.outcome)
        val name = CrlSetFixture.sha256Hex(crx)
        assertContentEquals(crx, f.storage.read("crlset/full/generations/$name"))
        assertEquals(Pointer(name, null), PointerJson.read(f.storage.read("crlset/full/current")!!))
        assertTrue(f.storage.read("crlset/full/updater.json") != null)
        // Nothing but the cohort's three kinds of key: no blobs.
        assertEquals(
            setOf("crlset/full/generations/$name", "crlset/full/current", "crlset/full/updater.json"),
            f.storage.names(),
        )
    }

    @Test
    fun `a restart loads it, verifying and parsing again`() {
        val f = CrlSetFixture()
        val notAfter = now / 1_000 + 3_600
        f.serve(CrlSetFixture.crx(100, version = "1.2", notAfterSeconds = notAfter))
        f.sync()
        val restarted = CrlSetFixture(f.storage)
        assertEquals(0, restarted.sync.recover())
        assertFalse(restarted.sync.unresolved)
        assertFalse(restarted.sync.servedNoLive)
        val published =
            restarted.snapshot.snapshot.datasets
                .getValue(Dataset.CRLSET)
        assertEquals("100", published.generationId)
        assertEquals(Freshness.NOT_AFTER, published.freshness)
        assertEquals(notAfter * 1_000, published.sourceTimestampMillis)
        assertFalse(published.pending)
        assertEquals(1L, restarted.snapshot.snapshot.generationEpoch)
        val live = assertIs<CrlSetGeneration>(published.pathEvidence)
        assertEquals("1.2", live.version)
        assertEquals(live.name, published.generationFile)
        // Load verifies under the configured pins: the production pins refuse a test-signed file.
        val production =
            CrlSetStore(
                f.storage,
                ChromeCrlSet.FULL,
                dev.revokt.verify.JcaSignatureVerifier(),
                CrxArchive.MAX_CRX_BYTES,
            )
        assertEquals(StoreRead.Malformed, production.load(live.name))
    }

    @Test
    fun `a stored file with one flipped bit, or over MAX_CRX_BYTES, is a failed load and the chain takes previous`() {
        val f = CrlSetFixture()
        f.serve(CrlSetFixture.crx(100))
        f.sync()
        f.serve(CrlSetFixture.crx(101))
        f.sync(now + 1)
        val pointer = (f.store.pointer() as StoreRead.Found).value
        val live = pointer.live
        val previous = checkNotNull(pointer.previous)
        // One flipped bit: the file no longer re-hashes to its name.
        val key = "crlset/full/generations/$live"
        val bytes = f.storage.read(key)!!
        f.storage.write(key, bytes.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() })
        val flipped = CrlSetFixture(f.storage)
        assertEquals(1, flipped.sync.recover())
        assertEquals("100", flipped.live()!!.generationId)
        assertTrue(flipped.sync.servedNoLive)
        // A file over MAX_CRX_BYTES, under its own hash, as live.
        val big = ByteArray((CrxArchive.MAX_CRX_BYTES + 1).toInt())
        val bigName = CrlSetFixture.sha256Hex(big)
        f.storage.write("crlset/full/generations/$bigName", big)
        f.store.point(Pointer(bigName, previous))
        val over = CrlSetFixture(f.storage)
        assertEquals(1, over.sync.recover())
        assertEquals("100", over.live()!!.generationId)
        // Neither live nor previous loads: nothing is served, each failure counted once.
        f.storage.write("crlset/full/generations/$previous", ByteArray(3))
        val none = CrlSetFixture(f.storage)
        assertEquals(2, none.sync.recover())
        assertNull(none.live())
    }

    @Test
    fun `prune keeps live and previous and deletes older generation files`() {
        val f = CrlSetFixture()
        val names =
            (100L..102L).map { seq ->
                CrlSetFixture
                    .crx(seq)
                    .also {
                        f.serve(it)
                        f.sync(now + seq)
                    }.let(CrlSetFixture::sha256Hex)
            }
        assertEquals(setOf(names[1], names[2]), f.store.generationNames())
        assertEquals(Pointer(names[2], names[1]), (f.store.pointer() as StoreRead.Found).value)
    }

    @Test
    fun `a cohort change neither reads nor floors on the other cohort's state`() {
        val storage = InMemoryStorage()
        val full = CrlSetFixture(storage)
        full.serve(CrlSetFixture.crx(100))
        full.sync()
        val fullKeys = storage.names()
        val low = CrlSetFixture(storage, ChromeCrlSet.ANDROID_LOW_MEMORY)
        assertEquals(0, low.sync.recover())
        assertNull(low.live())
        // The full cohort's watermark of 100 does not floor the low-memory cohort.
        low.serve(CrlSetFixture.crx(90))
        assertEquals(SyncOutcome.INSTALLED, low.sync().result.outcome)
        assertEquals(90L, low.updater()?.watermarkMillis)
        assertTrue(low.checks().single().endsWith("acceptformat%3Dcrx3"), low.checks().single())
        assertTrue(storage.names().containsAll(fullKeys))
        assertTrue(storage.names().any { it.startsWith("crlset/android-low-memory/generations/") })
        assertEquals(100L, full.updater()?.watermarkMillis)
    }

    @Test
    fun `a sync at the live Sequence re-flips a pointer that does not name it, or heal-installs the CRX`() {
        val f = CrlSetFixture()
        val crx = CrlSetFixture.crx(100)
        val name = CrlSetFixture.sha256Hex(crx)
        f.serve(crx)
        f.sync()
        // A pointer that does not read: the re-flip points it at the served file, UNCHANGED, with no publish.
        f.storage.write("crlset/full/current", "{".encodeToByteArray())
        val epoch = f.snapshot.snapshot.generationEpoch
        val reflip = f.sync(now + 1)
        assertEquals(SyncOutcome.UNCHANGED, reflip.result.outcome, "${reflip.result}")
        assertEquals(1, reflip.storeFailures, "the malformed pointer")
        assertEquals(Pointer(name, null), (f.store.pointer() as StoreRead.Found).value)
        assertEquals(epoch, f.snapshot.snapshot.generationEpoch)
        // The served file gone too: the heal-install writes the CRX as fetched and points at it, still UNCHANGED.
        f.storage.write("crlset/full/current", "{".encodeToByteArray())
        f.store.deleteGeneration(name)
        val heal = f.sync(now + 2)
        assertEquals(SyncOutcome.UNCHANGED, heal.result.outcome, "${heal.result}")
        assertEquals(emptyMap(), heal.result.installed)
        assertContentEquals(crx, f.storage.read("crlset/full/generations/$name"))
        assertEquals(name, (f.store.pointer() as StoreRead.Found).value.live)
    }
}
