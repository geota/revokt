// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EvaluatorRig
import dev.revokt.RevoktTestingApi
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.canonicalSubject
import dev.revokt.engine.evaluate.StubEngine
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
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Spec §7.4 "The preload set" (test-plan.md `PreloadIndexTest`), the engine's half: an install publishes its set
 * ([PreloadPublication.refresh]), and each index is republished with it under a new `AnchorSnapshot.id` whose
 * `preloadGenerationId` is the generation's, its anchors as they are and the set's candidates shared, not parsed again;
 * a set that fails to build at load is a failed load, and the published set stays; and `Verdict.dataStates[INTERMEDIATES]`
 * is the generation of the set the decision's index holds while an install races the evaluation. The trust managers'
 * wiring is revokt-jsse's `PreloadIndexWiringTest`.
 */
@OptIn(RevoktTestingApi::class)
internal class PreloadIndexTest : PreloadFixture() {
    private val logged = ArrayList<String>()
    private val publication = PreloadPublication({ snapshot.snapshot }, ::canonicalSubject) { _, m, _ -> logged += m }

    private val h = Honest()
    private val honest =
        h.fixture(
            "honest",
            presented = listOf(h.leaf, h.intermediate),
            walk = ExpectedWalk.found(h.path),
        )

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
    fun `an install publishes its set, and an index is republished with it under a new id, its anchors as they are`() {
        assertFalse(publication.refresh(), "no generation yet: nothing to publish")
        assertNull(publication.published)
        install(ts, pres)
        assertTrue(publication.refresh())
        val published = assertNotNull(publication.published)
        assertEquals("$ts", published.generationId)
        val before = indexed(41)
        val after = publication.republish(before)
        assertNotEquals(before.snapshot.id, after.snapshot.id)
        assertEquals("$ts", after.snapshot.preloadGenerationId)
        assertNull(before.snapshot.preloadGenerationId)
        assertContentEquals(before.snapshot.sha256, after.snapshot.sha256)
        assertEquals(before.snapshot.anchors.map { it.toList() }, after.snapshot.anchors.map { it.toList() })
        assertEquals(before.snapshot.createdMillis, after.snapshot.createdMillis)
        // The anchors are the same parsed certificates, and the set's three certificates are the preload.
        assertSame(before.index.store, after.index.store)
        assertEquals(3, after.index.preload.size)
        assertSame(published, after.preload)
        // A second index shares the one parse of the set.
        val other = publication.republish(indexed(42))
        assertSame(after.index.preloadPart, other.index.preloadPart)
        // An index that holds the published set is not republished.
        assertSame(after, publication.republish(after))
        assertFalse(publication.refresh(), "the same generation: nothing to publish")
    }

    @Test
    fun `a later install publishes its own set, and a rebuild with it names its generation`() {
        install(ts, pres)
        publication.refresh()
        val first = publication.republish(indexed(41))
        val next = ts + day
        install(next, pres + pre(4, next))
        assertTrue(publication.refresh())
        val second = publication.republish(first)
        assertEquals("$next", second.snapshot.preloadGenerationId)
        assertEquals(4, second.index.preload.size)
        assertNotEquals(first.snapshot.id, second.snapshot.id)
    }

    @Test
    fun `a set that fails to build at load is a failed load, and the published set stays`() {
        install(ts, pres)
        publication.refresh()
        val held = publication.republish(indexed(41))
        // The next generation's bodies are written, but its load-back reads none of them: the set does not build.
        val next = ts + day
        preload.ts = next
        pres = pres + pre(4, next)
        storage.hidden = { it.startsWith("intermediates/all/blobs/") }
        val run = preloadSync(preloadServer(), now = next + hour)
        run.assert(SyncFailure.STORE_FAILED)
        assertTrue(run.storeFailures >= 1, "${run.storeFailures}")
        assertEquals("$ts", generation(Dataset.INTERMEDIATES).generationId)
        assertFalse(publication.refresh())
        assertEquals("$ts", publication.published?.generationId)
        assertSame(held, publication.republish(held))
    }

    @Test
    fun `a served entry with no generation leaves the published set in place`() {
        install(ts, pres)
        publication.refresh()
        val current = snapshot.snapshot
        snapshot.publish(
            GenerationSnapshot(
                current.generationEpoch + 1,
                current.datasets + (Dataset.INTERMEDIATES to noGeneration()),
                null,
            ),
        )
        assertFalse(publication.refresh())
        assertEquals("$ts", publication.published?.generationId)
    }

    @Test
    fun `the INTERMEDIATES data state is the held set's generation while an install races the evaluation`() {
        install(ts, pres)
        publication.refresh()
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED))
        rig.indexed = publication.republish(checkNotNull(rig.indexed))
        // The next generation is served, and not yet republished: the decision reads the index's set.
        val next = ts + day
        install(next, pres + pre(4, next))
        rig.generation = snapshot.snapshot
        assertEquals("$next", rig.generation.datasets[Dataset.INTERMEDIATES]?.generationId)
        val racing = rig.presented(honest.presented)
        assertEquals("$ts", racing.dataStates[Dataset.INTERMEDIATES]?.generationId)
        assertEquals(rig.indexed?.snapshot?.preloadGenerationId, racing.dataStates[Dataset.INTERMEDIATES]?.generationId)
        // Republished, the next evaluation reads the new set, with the served generation's age.
        publication.refresh()
        rig.indexed = publication.republish(checkNotNull(rig.indexed))
        val after = rig.presented(honest.presented).dataStates.getValue(Dataset.INTERMEDIATES)
        assertEquals("$next", after.generationId)
        assertEquals(rig.generation.datasets[Dataset.INTERMEDIATES]?.sourceTimestampMillis, after.sourceTimestampMillis)
        // An index that holds no set reports no generation, though one is served: the set counts once it is held.
        rig.indexed = AnchorSnapshots.withPreload(checkNotNull(rig.indexed), null)
        val none = rig.presented(honest.presented).dataStates.getValue(Dataset.INTERMEDIATES)
        assertNull(none.generationId)
        assertFalse(none.pending)
    }

    private fun noGeneration() =
        dev.revokt.engine.generation
            .DatasetGeneration(null, null, false, null, null, false, false)
}
