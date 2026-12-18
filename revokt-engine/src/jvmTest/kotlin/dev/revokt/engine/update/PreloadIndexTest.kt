// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EvaluatorRig
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.runtime.PreloadPublication
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.fixture
import dev.revokt.testing.Honest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Spec §7.4 "The preload set" (test-plan.md `PreloadIndexTest`), the engine's half, over real syncs with the
 * publication hooked to the generation reference as `CrliteRuntime` hooks it: an install republishes every index with
 * its set under a new `AnchorSnapshot.id` whose `preloadGenerationId` is the generation's, before the generation is
 * served, its anchors as they are and the set's candidates shared; an `UNCHANGED` poll republishes nothing and carries its
 * freshness to the held set; a set that fails to build at load is a failed load, and the published set stays; a served
 * entry with no generation unpublishes the set; and `Verdict.dataStates[INTERMEDIATES]` is the generation of the set
 * the decision's index holds while an install races the evaluation. The trust managers' wiring is revokt-jsse's
 * `PreloadIndexWiringTest`.
 */
@OptIn(RevoktTestingApi::class)
internal class PreloadIndexTest : PreloadFixture() {
    private val publication = PreloadPublication()

    private val h = Honest()
    private val honest =
        h.fixture(
            "honest",
            presented = listOf(h.leaf, h.intermediate),
            walk = ExpectedWalk.found(h.path),
        )

    /** The indexes the binding would hold, republished by the publication as the binding's are. */
    private var indexes: List<IndexedSnapshot> = listOf(indexed(41), indexed(42))

    /** What the generation reference served when each republication was applied, and the set it was given. */
    private val republications = ArrayList<Pair<String?, String?>>()

    /** When set, preparing throws after it has prepared the first replacement: a failure mid-preparation. */
    private var failAfterFirst = false

    init {
        snapshot.beforePublish = publication::beforePublish
        publication.prepare = { set ->
            val prepared =
                indexes.mapIndexed { i, index ->
                    check(!(failAfterFirst && i == 1)) { "preparing failed" }
                    AnchorSnapshots.withPreload(index, set)
                }
            (
                {
                    republications +=
                        snapshot.snapshot.datasets[Dataset.INTERMEDIATES]?.generationId to set?.generationId
                    indexes = prepared
                }
            )
        }
    }

    private fun indexed(id: Long): IndexedSnapshot = EvaluatorRig.indexed(listOf(h.root.der), id)

    private fun install(
        at: Long,
        records: List<Pre>,
    ) {
        preload.ts = at
        pres = records
        preloadSync(preloadServer(), now = at + hour).assert(SyncOutcome.INSTALLED)
    }

    @Test
    fun `an install republishes every index with its set before the generation is served, its anchors as they are`() {
        val before = indexes
        install(ts, pres)
        // One republication, which ran while the reference still served no generation.
        assertEquals(listOf<Pair<String?, String?>>(null to "$ts"), republications)
        val published = assertNotNull(publication.published)
        assertEquals("$ts", published.generationId)
        for ((b, a) in before.zip(indexes)) {
            assertNotEquals(b.snapshot.id, a.snapshot.id)
            assertEquals("$ts", a.snapshot.preloadGenerationId)
            assertNull(b.snapshot.preloadGenerationId)
            assertContentEquals(b.snapshot.sha256, a.snapshot.sha256)
            assertSame(AnchorSnapshots.anchorMaterial(b.snapshot), AnchorSnapshots.anchorMaterial(a.snapshot))
            assertEquals(b.snapshot.createdMillis, a.snapshot.createdMillis)
            // The anchors are the same parsed certificates, and the set's three certificates are the preload.
            assertSame(b.index.store, a.index.store)
            assertEquals(3, a.index.preload.size)
            assertSame(published, a.preload)
        }
        // The indexes share the one parse of the set; one holding it already is not republished.
        assertSame(indexes[0].index.preloadPart, indexes[1].index.preloadPart)
        assertSame(indexes[0], publication.holding(indexes[0]))
    }

    @Test
    fun `a later install publishes its own set, and an UNCHANGED poll republishes nothing`() {
        install(ts, pres)
        val first = indexes
        // The same collection polled again: UNCHANGED, the same generation served with its poll's time.
        preloadSync(preloadServer(), now = ts + 2 * hour).assert(SyncOutcome.UNCHANGED)
        assertSame(first, indexes)
        assertEquals(1, republications.size)
        val next = ts + day
        install(next, pres + pre(4, next))
        assertEquals("$ts" to "$next", republications.last())
        assertEquals(listOf("$next"), indexes.map { it.snapshot.preloadGenerationId }.distinct())
        assertEquals(4, indexes[0].index.preload.size)
        assertNotEquals(first[0].snapshot.id, indexes[0].snapshot.id)
    }

    @Test
    fun `an UNCHANGED poll's freshness reaches the held set, so a replacement never ages it from the older poll`() {
        install(ts, pres)
        val heldA = indexes[0]
        val installedAt = ts + hour
        val polledAt = ts + 20 * hour
        preloadSync(preloadServer(), now = polledAt).assert(SyncOutcome.UNCHANGED)
        assertEquals(polledAt, publication.published?.latest?.sourceTimestampMillis)
        // B is served while an evaluation still holds A: it reports A at its latest poll.
        val next = ts + day
        install(next, pres + pre(4, next))
        val now = ts + 30 * hour
        // A threshold between A's age since its latest poll (10 h) and since its install (29 h).
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rejectStaleAfterMillis(Dataset.INTERMEDIATES, 15 * hour)
                .build()
        val rig = EvaluatorRig(honest, policy, snapshot.snapshot, clock = { now })
        rig.indexed = AnchorSnapshots.withPreload(checkNotNull(rig.indexed), heldA.preload)
        val state = rig.presented(honest.presented).dataStates.getValue(Dataset.INTERMEDIATES)
        assertEquals("$ts", state.generationId)
        assertEquals(polledAt, state.sourceTimestampMillis)
        assertEquals(now - polledAt, state.ageMillis)
        assertTrue(Rule.STALE !in state.rules, "${state.rules}; installed at $installedAt")
    }

    @Test
    fun `a set that fails to build at load is a failed load, and the published set stays`() {
        install(ts, pres)
        val held = indexes
        // The next generation's bodies are written, but its load-back reads none of them: the set does not build.
        val next = ts + day
        preload.ts = next
        pres = pres + pre(4, next)
        storage.hidden = { it.startsWith("intermediates/all/blobs/") }
        val run = preloadSync(preloadServer(), now = next + hour)
        run.assert(SyncFailure.STORE_FAILED)
        assertTrue(run.storeFailures >= 1, "${run.storeFailures}")
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals("$ts", publication.published?.generationId)
        assertSame(held, indexes)
    }

    @Test
    fun `a republication failing after one prepared index changes nothing, and the install fails before its flip`() {
        install(ts, pres)
        val held = indexes
        val pointed = preloadLive()
        val next = ts + day
        failAfterFirst = true
        preload.ts = next
        pres = pres + pre(4, next)
        val run = preloadSync(preloadServer(), now = next + hour)
        run.assert(SyncFailure.INTERNAL_ERROR)
        // Every reader keeps A: the indexes, the published set, the generation reference and the pointer.
        assertSame(held, indexes)
        assertEquals("$ts", publication.published?.generationId)
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertEquals(pointed, preloadLive())
        // The retry prepares again and commits B to every index.
        failAfterFirst = false
        preloadSync(preloadServer(), now = next + 2 * hour).assert(SyncOutcome.INSTALLED)
        assertEquals("$next", publication.published?.generationId)
        assertEquals(listOf("$next"), indexes.map { it.snapshot.preloadGenerationId }.distinct())
        assertEquals("$next", generation(Dataset.INTERMEDIATES).generationId)
    }

    @Test
    fun `a removal failing after one prepared index changes nothing, A still served, and a retry removes`() {
        install(ts, pres)
        val held = indexes
        val served = snapshot.snapshot
        val none =
            GenerationSnapshot(
                served.generationEpoch + 1,
                served.datasets + (Dataset.INTERMEDIATES to noGeneration()),
                null,
            )
        failAfterFirst = true
        assertFailsWith<IllegalStateException> { snapshot.publish(none) }
        // No split: the reference still serves A, every index and the published set still hold it.
        assertSame(served, snapshot.snapshot)
        assertSame(held, indexes)
        assertEquals("$ts", publication.published?.generationId)
        failAfterFirst = false
        snapshot.publish(none)
        assertNull(snapshot.snapshot.datasets[Dataset.INTERMEDIATES]?.generationId)
        assertNull(publication.published)
        assertEquals(listOf(null), indexes.map { it.snapshot.preloadGenerationId }.distinct())
    }

    @Test
    fun `a same-timestamp reinstall lends no freshness to a retired publication an evaluation still holds`() {
        install(ts, pres)
        val retired = checkNotNull(indexes[0].preload)
        val served = snapshot.snapshot
        // A reset that left no generation, then the same <ts> installed again at a later verified poll.
        snapshot.publish(
            GenerationSnapshot(
                served.generationEpoch + 1,
                served.datasets + (Dataset.INTERMEDIATES to noGeneration()),
                null,
            ),
        )
        val repolled = generation(Dataset.INTERMEDIATES, served).copy(sourceTimestampMillis = ts + 20 * hour)
        snapshot.publish(
            GenerationSnapshot(served.generationEpoch + 2, served.datasets + (Dataset.INTERMEDIATES to repolled), null),
        )
        assertNotSame(retired, publication.published)
        val now = ts + 30 * hour
        // A threshold between the reinstall's age (10 h) and the retired publication's (29 h).
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rejectStaleAfterMillis(Dataset.INTERMEDIATES, 15 * hour)
                .build()
        val rig = EvaluatorRig(honest, policy, snapshot.snapshot, clock = { now })
        rig.indexed = AnchorSnapshots.withPreload(checkNotNull(rig.indexed), retired)
        val state = rig.presented(honest.presented).dataStates.getValue(Dataset.INTERMEDIATES)
        assertEquals(ts + hour, state.sourceTimestampMillis, "the retired publication's own poll")
        assertTrue(Rule.STALE in state.rules, "${state.rules}")
    }

    @Test
    fun `a served entry with no generation unpublishes the set, and the same generation served again republishes it`() {
        install(ts, pres)
        val served = snapshot.snapshot
        snapshot.publish(
            GenerationSnapshot(
                served.generationEpoch + 1,
                served.datasets + (Dataset.INTERMEDIATES to noGeneration()),
                null,
            ),
        )
        assertNull(publication.published)
        // Unpublished once the reference serves no generation: until then every index held the set it served.
        assertEquals(null to null, republications.last())
        assertEquals(listOf(null), indexes.map { it.snapshot.preloadGenerationId }.distinct())
        // The same signed <ts> installed again is published again.
        snapshot.publish(served)
        assertEquals("$ts", publication.published?.generationId)
        assertEquals(listOf("$ts"), indexes.map { it.snapshot.preloadGenerationId }.distinct())
        assertEquals(3, republications.size)
    }

    @Test
    fun `the INTERMEDIATES data state is the held set's generation while an install races the evaluation`() {
        install(ts, pres)
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED))
        rig.indexed = publication.holding(checkNotNull(rig.indexed))
        // The next generation is served, and this index was read before its republication.
        val next = ts + day
        install(next, pres + pre(4, next))
        rig.generation = snapshot.snapshot
        assertEquals("$next", rig.generation.datasets[Dataset.INTERMEDIATES]?.generationId)
        val racing = rig.presented(honest.presented)
        assertEquals("$ts", racing.dataStates[Dataset.INTERMEDIATES]?.generationId)
        assertEquals(rig.indexed?.snapshot?.preloadGenerationId, racing.dataStates[Dataset.INTERMEDIATES]?.generationId)
        // Republished, the next evaluation reads the new set, with the served generation's age.
        rig.indexed = publication.holding(checkNotNull(rig.indexed))
        val after = rig.presented(honest.presented).dataStates.getValue(Dataset.INTERMEDIATES)
        assertEquals("$next", after.generationId)
        assertEquals(rig.generation.datasets[Dataset.INTERMEDIATES]?.sourceTimestampMillis, after.sourceTimestampMillis)
        // An index that holds no set reports no generation, though one is served: the set counts once it is held.
        rig.indexed = AnchorSnapshots.withPreload(checkNotNull(rig.indexed), null)
        val none = rig.presented(honest.presented).dataStates.getValue(Dataset.INTERMEDIATES)
        assertNull(none.generationId)
        assertFalse(none.pending)
    }

    private fun generation(
        dataset: Dataset,
        of: GenerationSnapshot,
    ): DatasetGeneration = checkNotNull(of.datasets[dataset])

    private fun noGeneration() = DatasetGeneration(null, null, false, null, null, false, false)
}
