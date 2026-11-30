// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.UpdateFixtures
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.Timeout
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `sync()` with no fetching source (spec §4 `sync`, §6.5 seed-load rule and "Prune", §8 `STALE` gate): the seed source
 * re-opened and loaded through the seed loader's verify-then-install path, a completed attempt either way, an install
 * pruned to as a sync install is, and a seed that does not load `FAILED` with `SEED_UNREADABLE`, nothing written.
 */
@Timeout(60)
internal class CrliteRuntimeSeedSyncTest : SeedFixture() {
    /** The seed artifact the source opens now: an air-gapped refresh replaces it, then calls `sync()`. */
    private var artifact: ByteArray? = null

    private val engine = TestEngine()

    private val runtime =
        CrliteRuntime(
            seed = Counted { artifact }.source,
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

    private val now = ts + 2 * hour

    private fun pointer(): Pointer = assertNotNull((store.pointer() as? StoreRead.Found)?.value, "the pointer reads")

    private fun crlite(): DatasetGeneration = assertNotNull(runtime.snapshot.snapshot.datasets[Dataset.CRLITE])

    /** The seed's generation id at [at], `"<ts>/<last placed record id>"`. */
    private fun seedId(at: Long) = "$at/${delta.id}"

    /** A delta only [withExtra]'s generation names, so its blob goes with that generation. */
    private val extra =
        Rec(
            "d2",
            true,
            delta.effectiveTimestamp + 1,
            "d2.filter.delta",
            UpdateFixtures.v4(listOf(UpdateFixtures.log(2) to (1L to 2L))),
            parent = full.id,
        )

    private val extraBlob get() = store.blobKey(extra.body.toByteString().sha256())

    /** A stored seed generation at [at] that names [extra] too. */
    private fun withExtra(at: Long): String = installed(load(Seed(records = listOf(full, delta, extra), ts = at))).name

    /** `start()` and its start task with the seed at [at] as the artifact, at [now]. */
    private fun start(at: Long = ts) {
        artifact = Seed(ts = at).bytes()
        runtime.startTask(runtime.startSeed(soleSeed = false, nowMillis = now)) { now }
    }

    /** The artifact replaced by [seed], then `sync()` at [at]: no next sync is due, nothing polls. */
    private fun refresh(
        seed: Seed?,
        at: Long = now + hour,
    ): SyncResult {
        artifact = seed?.bytes()
        val step = runtime.syncStep(at)
        assertNull(step.nextAtMillis, "nothing polls")
        assertNull(step.fatal)
        return step.result
    }

    private fun SyncResult.assert(
        outcome: SyncOutcome,
        failure: SyncFailure? = null,
    ) = assertEquals(outcome to failure, this.outcome to this.failure, "$this")

    @Test
    fun `a replaced newer seed installs on sync(), the watermark intact, the older generation pruned`() {
        // A store whose live is the seed at ts, and an older generation at ts - 1 h naming a blob of its own.
        val oldest = withExtra(ts - hour)
        val previous = installedAt(ts)
        reset(keepStore = true)
        // A fetching source once raised the watermark above every seed here.
        store.writeUpdater(updater(now).copy(watermarkMillis = ts + 5 * hour), now)
        start()
        assertEquals(seedId(ts), crlite().generationId)
        val at = now + hour
        val result = refresh(Seed(ts = ts + hour), at)
        result.assert(SyncOutcome.INSTALLED)
        assertEquals(mapOf(Dataset.CRLITE to seedId(ts + hour)), result.installed)
        assertNull(result.sourceId)
        assertEquals(seedId(ts + hour), crlite().generationId)
        assertTrue(crlite().fromSeed)
        assertTrue(crlite().staleGateOpen, "with no fetching source the gate is open")
        val pointer = pointer()
        assertEquals(previous, pointer.previous, "the served generation is the previous")
        val record = updater(at)
        assertEquals(ts + 5 * hour, record.watermarkMillis, "the watermark intact")
        assertEquals(at, record.seedInstalledAtMillis)
        assertEquals(at, record.datasetLastAttemptAtMillis, "a completed attempt")
        // Prune: the generation the pointer no longer names goes, with the blob only it named.
        assertTrue(oldest !in store.generationNames(), "${store.generationNames()}")
        assertNull(storage.inner.read(extraBlob))
        assertEquals(setOf(pointer.live, previous), store.generationNames())
        assertEquals(0, runtime.counters.storeFailureCount)
    }

    @Test
    fun `the re-check never prunes a generation newer than the one it installs`() {
        // A newer generation an interrupted install left on disk, named by no pointer.
        val live = installedAt(ts)
        val newer = installedAt(ts + 3 * hour)
        store.point(Pointer(live, null))
        reset(keepStore = true)
        start()
        refresh(Seed(ts = ts + hour)).assert(SyncOutcome.INSTALLED)
        assertTrue(newer in store.generationNames(), "${store.generationNames()}")
        assertEquals(seedId(ts + hour), crlite().generationId)
    }

    @Test
    fun `the re-check does not prune beside a pointer that did not read before the install`() {
        val oldest = withExtra(ts - hour)
        reset(keepStore = true)
        start(ts)
        // The pointer turns malformed after the start: the install heals it, and no prune follows (§6.5).
        storage.inner.write(pointerKey, "{".encodeToByteArray())
        refresh(Seed(ts = ts + hour)).assert(SyncOutcome.INSTALLED)
        assertEquals(seedId(ts + hour), assertNotNull(liveName()).let { stored(it).generationId })
        assertTrue(oldest in store.generationNames(), "not pruned")
        assertNotNull(storage.inner.read(extraBlob))
    }

    @Test
    fun `the re-check does not prune when a generation the pointer named did not read`() {
        val oldest = withExtra(ts - hour)
        reset(keepStore = true)
        val previous = installedAt(ts)
        reset(keepStore = true)
        start(ts)
        assertEquals(previous, pointer().live)
        // The pointed previous no longer reads: the pointer is trustworthy, but prune would read past it (§6.5).
        store.point(Pointer(previous, oldest))
        storage.inner.write(store.generationKey(oldest), byteArrayOf(1))
        refresh(Seed(ts = ts + hour)).assert(SyncOutcome.INSTALLED)
        assertTrue(oldest in store.generationNames(), "not pruned")
        assertNotNull(storage.inner.read(extraBlob))
    }

    @Test
    fun `an unchanged seed is UNCHANGED, its attempt recorded, the STALE gate open`() {
        start()
        val epoch = runtime.snapshot.snapshot.generationEpoch
        val before = contents() - updaterKey
        val at = now + hour
        refresh(Seed(ts = ts), at).assert(SyncOutcome.UNCHANGED)
        assertEquals(at, updater(at).datasetLastAttemptAtMillis)
        assertEquals(now, updater(at).seedInstalledAtMillis, "not installed again")
        assertEquals(before, contents() - updaterKey, "only updater.json written")
        assertEquals(epoch, runtime.snapshot.snapshot.generationEpoch)
        assertTrue(crlite().staleGateOpen)
        assertEquals(listOf(seedId(ts)), engine.prepared)
    }

    @Test
    fun `a seed older than the live generation is UNCHANGED, only its attempt written`() {
        start()
        val epoch = runtime.snapshot.snapshot.generationEpoch
        val before = contents() - updaterKey
        val at = now + hour
        // An older seed naming a blob the store does not hold: no generation, blob or pointer is written for it.
        refresh(Seed(records = listOf(full, delta, extra), ts = ts - hour), at).assert(SyncOutcome.UNCHANGED)
        assertEquals(at, updater(at).datasetLastAttemptAtMillis)
        assertEquals(now, updater(at).seedInstalledAtMillis)
        assertEquals(before, contents() - updaterKey, "only updater.json written")
        assertNull(storage.inner.read(extraBlob))
        assertEquals(epoch, runtime.snapshot.snapshot.generationEpoch)
        assertEquals(seedId(ts), crlite().generationId)
    }

    @Test
    fun `beside a pointer that cannot be trusted, a newer stored generation is adopted and served`() {
        start()
        // A newer generation on disk, then a malformed pointer: rule (b) adopts it rather than install the seed.
        val newer = installedAt(ts + 3 * hour)
        storage.inner.write(pointerKey, "{".encodeToByteArray())
        val at = now + hour
        val result = refresh(Seed(ts = ts + hour), at)
        result.assert(SyncOutcome.INSTALLED)
        assertEquals(mapOf(Dataset.CRLITE to seedId(ts + 3 * hour)), result.installed)
        assertEquals(Pointer(newer, null), pointer())
        assertEquals(newer, crlite().generationFile, "the pointer and the engine agree")
        assertEquals(seedId(ts + 3 * hour), crlite().generationId)
        assertEquals(seedId(ts + 3 * hour), engine.prepared.last())
        assertEquals(at, updater(at).datasetLastAttemptAtMillis)
        assertTrue(seedId(ts + hour) !in engine.prepared, "the seed is not installed")
    }

    @Test
    fun `the watermark is never lowered while a generation is live, even beside a pointer that cannot be trusted`() {
        start()
        store.writeUpdater(updater(now).copy(watermarkMillis = ts + 5 * hour), now)
        // No pointer to vouch for the live generation, which the engine still serves: the seed installs beside it.
        storage.inner.delete(pointerKey)
        val at = now + hour
        refresh(Seed(ts = ts + hour), at).assert(SyncOutcome.INSTALLED)
        assertEquals(ts + 5 * hour, updater(at).watermarkMillis)
        assertEquals(seedId(ts + hour), crlite().generationId)
    }

    @Test
    fun `a seed for another channel is FAILED with SEED_UNREADABLE, nothing written, and logged`() {
        start()
        val before = contents()
        val other = Seed(ts = ts + hour).apply { header = header + ("channel" to "DEFAULT") }
        refresh(other).assert(SyncOutcome.FAILED, SyncFailure.SEED_UNREADABLE)
        assertEquals(before, contents())
        assertEquals(seedId(ts), crlite().generationId)
        assertTrue(recording.messages.any { "SEED_CHANNEL_MISMATCH" in it.second }, "${recording.messages}")
        val state = runtime.state(RevoktLifecycle.STARTED, Enforcement.ENFORCE, emptyList(), null, now + hour)
        assertTrue(state.warnings.isEmpty(), "never a RevoktState warning: ${state.warnings}")
    }

    @Test
    fun `a seed that fails verification is FAILED with SEED_UNREADABLE, nothing written, the live kept`() {
        start()
        val before = contents()
        val epoch = runtime.snapshot.snapshot.generationEpoch
        // A newer seed whose signature is over the older payload: it does not verify.
        val forged = Seed(ts = ts + hour).apply { signature = Seed().signature() }
        val result = refresh(forged)
        result.assert(SyncOutcome.FAILED, SyncFailure.SEED_UNREADABLE)
        assertEquals(before, contents(), "nothing written")
        assertEquals(seedId(ts), crlite().generationId)
        assertEquals(epoch, runtime.snapshot.snapshot.generationEpoch)
        assertEquals(listOf(seedId(ts)), engine.prepared, "never prepared")
    }

    @Test
    fun `a seed source that opens no archive is FAILED with SEED_UNREADABLE, nothing written`() {
        start()
        val before = contents()
        refresh(null).assert(SyncOutcome.FAILED, SyncFailure.SEED_UNREADABLE)
        assertEquals(before, contents())
        assertEquals(seedId(ts), crlite().generationId)
        val state = runtime.state(RevoktLifecycle.STARTED, Enforcement.ENFORCE, emptyList(), null, now + hour)
        assertTrue(state.warnings.isEmpty(), "never a RevoktState warning: ${state.warnings}")
    }

    @Test
    fun `a store read that throws is FAILED with STORE_FAILED, nothing written`() {
        start()
        val before = contents()
        storage.failRead = { if (it == updaterKey) IOException("disk") else null }
        refresh(Seed(ts = ts + hour)).assert(SyncOutcome.FAILED, SyncFailure.STORE_FAILED)
        storage.failRead = { null }
        assertEquals(before, contents())
        assertEquals(seedId(ts), crlite().generationId)
    }
}
