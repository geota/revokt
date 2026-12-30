// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.ChromeCrlSet
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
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

    // The #555 review's cases: what an install reads before it writes, repairs that never move back, deletion guards.

    private fun key(name: String) = "crlset/full/generations/$name"

    private fun pointer(f: CrlSetFixture): Pointer = (f.store.pointer() as StoreRead.Found).value

    /** Installs each Sequence in turn through [f]'s sync; the names of their CRX files. */
    private fun installAll(
        f: CrlSetFixture,
        vararg sequences: Long,
    ): List<String> =
        sequences.map { seq ->
            val crx = CrlSetFixture.crx(seq)
            f.serve(crx)
            assertEquals(SyncOutcome.INSTALLED, f.sync(now + seq).result.outcome, "install $seq")
            CrlSetFixture.sha256Hex(crx)
        }

    /** Stores the CRX of [sequence] under its own name, named by no pointer (an interrupted install's file). */
    private fun unnamed(
        f: CrlSetFixture,
        sequence: Long,
    ): String = checkNotNull(f.store.putGeneration(CrlSetFixture.crx(sequence)))

    @Test
    fun `an install that repairs a damaged pointed generation deletes nothing`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        val (n100, n101) = installAll(f, 100, 101)
        val older = unnamed(f, 99)
        val good = storage.read(key(n101))!!
        storage.write(key(n101), ByteArray(5))
        // The restart serves 100; the sync's CRX of 101 rewrites the damaged file and installs over it.
        val restarted = CrlSetFixture(storage)
        assertEquals(1, restarted.sync.recover())
        assertEquals("100", restarted.live()!!.generationId)
        restarted.serve(good)
        val run = restarted.sync(now + 1_000)
        assertEquals(SyncOutcome.INSTALLED, run.result.outcome, "${run.result}")
        assertEquals("101", restarted.live()!!.generationId)
        assertEquals(Pointer(n101, n100), pointer(restarted))
        // The pointer named a generation that did not load before the install: nothing is deleted.
        assertEquals(setOf(n100, n101, older), restarted.store.generationNames())
    }

    @Test
    fun `an equal-Sequence sync beside a newer loadable pointer does not move it back`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        val (n100, n101) = installAll(f, 100, 101)
        val good = storage.read(key(n101))!!
        storage.write(key(n101), ByteArray(5))
        val restarted = CrlSetFixture(storage)
        restarted.sync.recover()
        assertEquals("100", restarted.live()!!.generationId)
        // 101 loads again, so the pointer names a newer generation than the one served.
        storage.write(key(n101), good)
        restarted.serve(CrlSetFixture.crx(100))
        assertEquals(SyncOutcome.UNCHANGED, restarted.sync(now + 1_000).result.outcome)
        assertEquals(Pointer(n101, n100), pointer(restarted))
        // A 204 does not move it either.
        restarted.check = {
            dev.revokt.engine.fetch
                .response(204)
        }
        assertEquals(SyncOutcome.UNCHANGED, restarted.sync(now + 8 * 3_600_000L).result.outcome)
        assertEquals(Pointer(n101, n100), pointer(restarted))
    }

    @Test
    fun `a 204 after a failed pointer write re-flips from the re-verified served file`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        val (n100) = installAll(f, 100)
        val crx101 = CrlSetFixture.crx(101)
        val n101 = CrlSetFixture.sha256Hex(crx101)
        f.serve(crx101)
        storage.writeFails += "crlset/full/current"
        val failed = f.sync(now + 1_000).result
        assertEquals(SyncStopReason.STORE_FAILED, failed.stopReason)
        assertEquals("101", f.live()!!.generationId, "published before the flip")
        assertEquals(Pointer(n100, null), pointer(f))
        assertEquals(100L, f.updater()!!.watermarkMillis)
        // The retry's check names 101 and gets a 204: the served file re-verifies, the pointer and updater.json follow.
        f.check = {
            dev.revokt.engine.fetch
                .response(204)
        }
        val repaired = f.sync(now + 8 * 3_600_000L).result
        assertEquals(SyncOutcome.UNCHANGED, repaired.outcome, "$repaired")
        assertEquals(Pointer(n101, n100), pointer(f))
        assertEquals(101L, f.updater()!!.watermarkMillis)
        val restarted = CrlSetFixture(storage)
        restarted.sync.recover()
        assertEquals("101", restarted.live()!!.generationId)
    }

    @Test
    fun `a 204 after a failed updater write repairs the cursor and watermark from the re-verified file`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        installAll(f, 100)
        val crx101 = CrlSetFixture.crx(101)
        f.serve(crx101)
        storage.writeFails += "crlset/full/updater.json"
        assertEquals(SyncStopReason.STORE_FAILED, f.sync(now + 1_000).result.stopReason)
        assertEquals(CrlSetFixture.sha256Hex(crx101), pointer(f).live)
        assertEquals(100L, f.updater()!!.watermarkMillis, "the failure record keeps the old watermark")
        f.check = {
            dev.revokt.engine.fetch
                .response(204)
        }
        assertEquals(SyncOutcome.UNCHANGED, f.sync(now + 8 * 3_600_000L).result.outcome)
        assertEquals(101L, f.updater()!!.watermarkMillis)
        assertEquals(
            101L,
            f
                .updater()!!
                .sources
                .getValue("chrome-crlset")
                .lastVerifiedLastModified,
        )
        val restarted = CrlSetFixture(storage)
        restarted.sync.recover()
        assertEquals("101", restarted.live()!!.generationId)
    }

    @Test
    fun `an unsigned 204 never advances the watermark when the served file does not re-verify`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        val (n101) = installAll(f, 101)
        f.store.writeUpdater(f.updater()!!.copy(watermarkMillis = 100), now)
        storage.write(key(n101), ByteArray(5))
        f.check = {
            dev.revokt.engine.fetch
                .response(204)
        }
        val run = f.sync(now + 8 * 3_600_000L)
        assertEquals(SyncStopReason.STORE_FAILED, run.result.stopReason, "${run.result}")
        assertEquals(100L, f.updater()!!.watermarkMillis)
    }

    @Test
    fun `a failed updater repair at the live Sequence is STORE_FAILED and keeps the old watermark`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        installAll(f, 101)
        f.store.writeUpdater(f.updater()!!.copy(watermarkMillis = 100), now)
        f.serve(CrlSetFixture.crx(101))
        storage.writeFails += "crlset/full/updater.json"
        val run = f.sync(now + 8 * 3_600_000L)
        assertEquals(SyncStopReason.STORE_FAILED, run.result.stopReason, "${run.result}")
        assertEquals(100L, f.updater()!!.watermarkMillis)
        // Without the fault the same sync repairs it.
        assertEquals(SyncOutcome.UNCHANGED, f.sync(now + 16 * 3_600_000L).result.outcome)
        assertEquals(101L, f.updater()!!.watermarkMillis)
    }

    @Test
    fun `prune deletes nothing beside a pointer that did not read before the install`() {
        for (damage in listOf<
            (
                FaultyStorage,
            ) -> Unit,
        >(
            { it.inner.delete("crlset/full/current") },
            { it.write("crlset/full/current", "{".encodeToByteArray()) },
        )) {
            val storage = FaultyStorage()
            val f = CrlSetFixture(storage)
            installAll(f, 100)
            val older = unnamed(f, 98)
            damage(storage)
            f.serve(CrlSetFixture.crx(101))
            assertEquals(SyncOutcome.INSTALLED, f.sync(now + 1_000).result.outcome)
            assertTrue(older in f.store.generationNames())
        }
    }

    @Test
    fun `prune deletes nothing when the flipped pointer does not read back, or a read throws`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        installAll(f, 100)
        val older = unnamed(f, 98)
        // A pointer write the storage acknowledged and lost: prune reads the old pointer and refuses.
        storage.dropWrites += "crlset/full/current"
        f.serve(CrlSetFixture.crx(101))
        val dropped = f.sync(now + 1_000)
        assertEquals(SyncOutcome.INSTALLED, dropped.result.outcome)
        assertTrue(older in f.store.generationNames())
        // A listing that throws: every read precedes the first delete.
        storage.namesFail = true
        f.serve(CrlSetFixture.crx(102))
        assertEquals(SyncOutcome.INSTALLED, f.sync(now + 2_000).result.outcome)
        storage.namesFail = false
        assertTrue(older in f.store.generationNames())
    }

    @Test
    fun `prune keeps a newer generation that loads and deletes an older unnamed one`() {
        val f = CrlSetFixture()
        installAll(f, 100)
        val older = unnamed(f, 98)
        val newer = unnamed(f, 105)
        val (n101) = installAll(f, 101)
        val names = f.store.generationNames()
        assertTrue(newer in names, "an interrupted newer install survives")
        assertTrue(older !in names)
        assertTrue(n101 in names)
    }

    @Test
    fun `a validly signed CRX under another content address is a failed load`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        val (n100) = installAll(f, 100)
        // The CRX of 101, signed and valid, stored under a name that is not its SHA-256.
        val wrongName = CrlSetFixture.sha256Hex("not the CRX".encodeToByteArray())
        storage.write(key(wrongName), CrlSetFixture.crx(101))
        f.store.point(Pointer(wrongName, n100))
        assertEquals(StoreRead.Malformed, f.store.load(wrongName))
        val restarted = CrlSetFixture(storage)
        assertEquals(1, restarted.sync.recover())
        assertEquals("100", restarted.live()!!.generationId)
        // A file at its own content address whose proof does not verify is refused too.
        val unsigned =
            dev.revokt.engine.verify.crx.TestCrx(
                TestCrlSet.archive(TestCrlSet().set("Sequence", "102").bytes()).bytes(),
            )
        unsigned.proofs[0].flip = true
        val bad = unsigned.bytes()
        val badName = CrlSetFixture.sha256Hex(bad)
        storage.write(key(badName), bad)
        f.store.point(Pointer(badName, n100))
        val again = CrlSetFixture(storage)
        assertEquals(1, again.sync.recover())
        assertEquals("100", again.live()!!.generationId)
    }

    @Test
    fun `an expired CRLSet keeps its blocks and its NotAfter through recovery`() {
        val f = CrlSetFixture()
        val blocked = TestCrlSet.hash(7)
        val notAfter = now / 1_000 - 86_400
        f.serve(CrlSetFixture.crx(100, notAfterSeconds = notAfter, blocked = listOf(blocked)))
        f.sync()
        val restarted = CrlSetFixture(f.storage)
        restarted.sync.recover()
        val live = restarted.live()!!
        assertTrue(okio.ByteString.of(*blocked) in live.file.blockedSpkis)
        assertEquals(notAfter, live.file.notAfterSeconds)
        assertEquals(
            notAfter * 1_000,
            restarted.snapshot.snapshot.datasets
                .getValue(Dataset.CRLSET)
                .sourceTimestampMillis,
        )
    }

    // The #555 follow-up review's cases.

    @Test
    fun `prune deletes nothing when a generation the flipped pointer names is missing or malformed`() {
        for (damage in listOf<
            (
                FaultyStorage,
                String,
            ) -> Unit,
        >({ st, n -> st.inner.delete(key(n)) }, { st, n -> st.inner.write(key(n), ByteArray(5)) })) {
            val storage = FaultyStorage()
            val f = CrlSetFixture(storage)
            val (n100) = installAll(f, 100)
            val older = unnamed(f, 98)
            // The flip names 100 as previous; it goes bad between the flip and prune's read-back.
            storage.afterWrite = { k -> if (k == "crlset/full/current") damage(storage, n100) }
            val crx = CrlSetFixture.crx(101)
            f.serve(crx)
            val run = f.sync(now + 1_000)
            storage.afterWrite = {}
            assertEquals(SyncOutcome.INSTALLED, run.result.outcome)
            assertEquals(1, run.storeFailures, "the refused prune")
            val kept =
                setOf(CrlSetFixture.sha256Hex(crx), older) +
                    setOfNotNull(n100.takeIf { storage.inner.read(key(it)) != null })
            assertEquals(kept, f.store.generationNames())
        }
    }

    @Test
    fun `a generation read that throws during prune's traversal deletes nothing`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        installAll(f, 100)
        val unnamedOnes = listOf(unnamed(f, 96), unnamed(f, 97), unnamed(f, 98))
        val crx = CrlSetFixture.crx(101)
        f.serve(crx)
        // The last unnamed generation prune reads throws: every read comes before the first delete.
        var reads = 0
        storage.onRead = { k ->
            if (unnamedOnes.any { k == key(it) } &&
                ++reads == unnamedOnes.size
            ) {
                error("traversal")
            }
        }
        val run = f.sync(now + 1_000)
        storage.onRead = {}
        assertEquals(SyncOutcome.INSTALLED, run.result.outcome)
        assertEquals(1, run.storeFailures, "the failed prune")
        assertTrue(f.store.generationNames().containsAll(unnamedOnes), "${f.store.generationNames()}")
    }

    @Test
    fun `an install beside a missing previously pointed generation deletes nothing`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        val (n100, n101) = installAll(f, 100, 101)
        val older = unnamed(f, 98)
        storage.inner.delete(key(n100))
        val crx = CrlSetFixture.crx(102)
        f.serve(crx)
        val run = f.sync(now + 1_000)
        assertEquals(SyncOutcome.INSTALLED, run.result.outcome)
        assertEquals(1, run.storeFailures, "the missing pointed generation, counted once")
        assertEquals(setOf(n101, older, CrlSetFixture.sha256Hex(crx)), f.store.generationNames())
    }

    @Test
    fun `an unsigned 204 cannot finish a failed re-flip beside an unverifiable file, and a 302 still installs`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        val (n100) = installAll(f, 100)
        val crx101 = CrlSetFixture.crx(101)
        f.serve(crx101)
        storage.writeFails += "crlset/full/current"
        assertEquals(SyncStopReason.STORE_FAILED, f.sync(now + 1_000).result.stopReason)
        storage.inner.write(key(CrlSetFixture.sha256Hex(crx101)), ByteArray(5))
        f.check = {
            dev.revokt.engine.fetch
                .response(204)
        }
        val refused = f.sync(now + 8 * 3_600_000L)
        assertEquals(SyncStopReason.STORE_FAILED, refused.result.stopReason, "${refused.result}")
        assertEquals(Pointer(n100, null), pointer(f))
        assertEquals(100L, f.updater()!!.watermarkMillis)
        // A 302 with a newer verified CRLSet installs normally.
        val crx102 = CrlSetFixture.crx(102)
        f.check = {
            dev.revokt.engine.fetch
                .response(302, ByteArray(0), "Location" to CrlSetFixture.CRX_URL)
        }
        f.serve(crx102)
        val installed = f.sync(now + 16 * 3_600_000L)
        assertEquals(SyncOutcome.INSTALLED, installed.result.outcome, "${installed.result}")
        assertEquals(Pointer(CrlSetFixture.sha256Hex(crx102), n100), pointer(f))
        assertEquals(102L, f.updater()!!.watermarkMillis)
    }

    @Test
    fun `a 204 after a completed repair refreshes nothing and republishes nothing`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        installAll(f, 100)
        f.serve(CrlSetFixture.crx(101))
        storage.writeFails += "crlset/full/current"
        f.sync(now + 1_000)
        f.check = {
            dev.revokt.engine.fetch
                .response(204)
        }
        val repairedAt = now + 8 * 3_600_000L
        assertEquals(SyncOutcome.UNCHANGED, f.sync(repairedAt).result.outcome)
        val verified =
            f
                .updater()!!
                .sources
                .getValue("chrome-crlset")
                .lastVerifiedAtMillis
        assertEquals(repairedAt, verified)
        val epoch = f.snapshot.snapshot.generationEpoch
        val later = now + 16 * 3_600_000L
        assertEquals(SyncOutcome.UNCHANGED, f.sync(later).result.outcome)
        assertEquals(
            verified,
            f
                .updater()!!
                .sources
                .getValue("chrome-crlset")
                .lastVerifiedAtMillis,
        )
        assertEquals(
            later,
            f
                .updater()!!
                .sources
                .getValue("chrome-crlset")
                .lastAttemptAtMillis,
        )
        assertEquals(epoch, f.snapshot.snapshot.generationEpoch)
    }

    @Test
    fun `a cancel during the staging write's preparatory read admits no write`() {
        val storage = FaultyStorage()
        val f = CrlSetFixture(storage)
        val crx = CrlSetFixture.crx(100)
        val key = key(CrlSetFixture.sha256Hex(crx))
        var signalled = false
        f.closed = { signalled }
        // close() lands while putGeneration reads the content-addressed key, which returns normally.
        storage.onRead = { if (it == key) signalled = true }
        f.serve(crx)
        val run = f.sync()
        storage.onRead = {}
        assertEquals(SyncStopReason.INTERNAL_ERROR, run.result.stopReason, "${run.result}")
        assertTrue(run.result.cause is dev.revokt.engine.update.InstallCancelled)
        assertNull(storage.inner.read(key), "no staging write after the signal")
        assertTrue(f.store.pointer() !is StoreRead.Found)
        assertNull(f.updater())
        assertNull(f.live())
    }
}
