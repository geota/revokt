// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.generation

import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.PreparedGeneration
import dev.revokt.RevoktInternalApi
import dev.revokt.Rule
import dev.revokt.engine.preload.PreloadSet
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** The internal generation snapshot (#120, spec §5.1 flow step 2): an immutable value the loader publishes. */
@OptIn(RevoktInternalApi::class)
class GenerationSnapshotTest {
    /** A prepared generation that only has its [generationId]. */
    private class Prepared(
        override val generationId: String,
        private val coverage: () -> Long? = { null },
    ) : PreparedGeneration {
        override val coverageEndMillis: Long? get() = coverage()

        override fun query(q: CrliteQuery): CrliteQueryResult = error("not in these tests")

        override fun close(): Unit = error("not in these tests")
    }

    private val seed =
        DatasetGeneration(
            generationId = "seed-2026-11-01",
            freshness = Freshness.SEED_SIGNED_TIME,
            fromSeed = true,
            sourceTimestampMillis = 1_700_000_000_000,
            seedFormat = 1,
            pending = false,
            staleGateOpen = false,
        )

    /** [seed] as a `CRLITE` entry holds it. */
    private val crlite = seed.copy(crlite = CrliteHandle.of(Prepared("seed-2026-11-01")))

    @Test
    fun `a queryable generation is carried exactly by a live CRLITE generation, and is that generation's`() {
        val s = GenerationSnapshot(1, mapOf(Dataset.CRLITE to crlite))
        assertSame(crlite.crlite, s.crlite)
        val missing =
            assertFailsWith<IllegalArgumentException> { GenerationSnapshot(1, mapOf(Dataset.CRLITE to seed)) }
        assertTrue("queryable generation" in missing.message!!, missing.message)
        val evidence = PathEvidence { _, _ -> emptyList() }
        assertFailsWith<IllegalArgumentException> {
            GenerationSnapshot(1, mapOf(Dataset.ONECRL to crlite.copy(pathEvidence = evidence)))
        }
        // No generation, no handle; and another generation's handle is refused.
        val none = seed.copy(generationId = null)
        assertNull(GenerationSnapshot(1, mapOf(Dataset.CRLITE to none)).crlite)
        assertNull(GenerationSnapshot(1, emptyMap()).crlite)
        assertFailsWith<IllegalArgumentException> {
            GenerationSnapshot(1, mapOf(Dataset.CRLITE to none.copy(crlite = crlite.crlite)))
        }
        val other = seed.copy(crlite = CrliteHandle.of(Prepared("another")))
        val thrown = assertFailsWith<IllegalArgumentException> { GenerationSnapshot(1, mapOf(Dataset.CRLITE to other)) }
        assertTrue("another generation" in thrown.message!!, thrown.message)
    }

    @Test
    fun `the coverage end is read once, null when it cannot tell or throws, and a fatal error propagates`() {
        var reads = 0
        val handle =
            CrliteHandle.of(
                Prepared("seed-2026-11-01") {
                    reads++
                    1_800_000_000_000
                },
            )
        val s = GenerationSnapshot(1, mapOf(Dataset.CRLITE to seed.copy(crlite = handle)))
        repeat(2) { assertEquals(1_800_000_000_000, s.coverageEndMillis) }
        assertEquals(1, reads)
        assertNull(GenerationSnapshot(1, mapOf(Dataset.CRLITE to crlite)).coverageEndMillis)
        assertNull(CrliteHandle.of(Prepared("g") { error("cannot tell") }).coverageEndMillis)
        assertFailsWith<OutOfMemoryError> { CrliteHandle.of(Prepared("g") { throw OutOfMemoryError("coverage") }) }
    }

    @Test
    fun `a LAST_VERIFIED_POLL generation carries its signed ts, and no other generation does`() {
        val polled =
            seed.copy(
                freshness = Freshness.LAST_VERIFIED_POLL,
                seedFormat = null,
                fromSeed = false,
                preload = PreloadSet.build("seed-2026-11-01", emptyList(), 0),
            )
        assertFailsWith<IllegalArgumentException> {
            GenerationSnapshot(
                1,
                mapOf(Dataset.INTERMEDIATES to polled),
            )
        }
        val signed = polled.copy(signedTimestampMillis = 1_699_000_000_000)
        assertEquals(
            1_699_000_000_000,
            GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to signed))
                .datasets.values
                .single()
                .signedTimestamp,
        )
        val unpolled =
            assertFailsWith<IllegalArgumentException> {
                GenerationSnapshot(1, mapOf(Dataset.CRLITE to crlite.copy(signedTimestampMillis = 1)))
            }
        assertTrue("a signed <ts>" in unpolled.message!!, unpolled.message)
        // No generation: no signed <ts>, whatever its freshness.
        val none = signed.copy(generationId = null, preload = null)
        assertFailsWith<IllegalArgumentException> { GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to none)) }
        GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to none.copy(signedTimestampMillis = null)))
    }

    @Test
    fun `a preload set is carried exactly by a live INTERMEDIATES generation, and is that generation's`() {
        val set = PreloadSet.build("1700000000000", emptyList(), 0)
        GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to onecrl.copy(preload = set)))
        val missing =
            assertFailsWith<IllegalArgumentException> {
                GenerationSnapshot(
                    1,
                    mapOf(Dataset.INTERMEDIATES to onecrl),
                )
            }
        assertTrue("preload set" in missing.message!!, missing.message)
        val seedSet = PreloadSet.build("seed-2026-11-01", emptyList(), 0)
        val others =
            mapOf(
                Dataset.CRLITE to crlite.copy(preload = seedSet),
                Dataset.ONECRL to onecrl.copy(preload = set, pathEvidence = PathEvidence { _, _ -> emptyList() }),
            )
        for ((dataset, generation) in others) {
            val thrown =
                assertFailsWith<IllegalArgumentException>("$dataset") {
                    GenerationSnapshot(1, mapOf(dataset to generation))
                }
            assertTrue("a preload set is set exactly" in thrown.message!!, thrown.message)
        }
        // No generation, no set; and a set built for another generation is refused.
        val pending = onecrl.copy(generationId = null, pending = true)
        GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to pending))
        assertFailsWith<IllegalArgumentException> {
            GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to pending.copy(preload = set)))
        }
        val other = PreloadSet.build("1600000000000", emptyList(), 0)
        val thrown =
            assertFailsWith<IllegalArgumentException> {
                GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to onecrl.copy(preload = other)))
            }
        assertTrue("another generation" in thrown.message!!, thrown.message)
    }

    @Test
    fun `a snapshot holds a read-only copy of its datasets and is a value`() {
        val given = mutableMapOf(Dataset.CRLITE to crlite)
        val s = GenerationSnapshot(3, given)
        given.clear()
        assertEquals(mapOf(Dataset.CRLITE to crlite), s.datasets)
        @Suppress("UNCHECKED_CAST") // The check is that the read-only view cannot be cast back and changed.
        assertFailsWith<UnsupportedOperationException> {
            (s.datasets as MutableMap<Dataset, DatasetGeneration>).clear()
        }
        val same = GenerationSnapshot(3, mapOf(Dataset.CRLITE to crlite))
        assertEquals(s, same)
        assertEquals(s.hashCode(), same.hashCode())
        assertEquals(s.toString(), same.toString())
        assertNotEquals(s, GenerationSnapshot(4, s.datasets))
        assertNotEquals(s, GenerationSnapshot(3, emptyMap()))
        // Handles compare by identity: one with the same id is another generation.
        val twin = seed.copy(crlite = CrliteHandle.of(Prepared("seed-2026-11-01")))
        assertNotEquals(s, GenerationSnapshot(3, mapOf(Dataset.CRLITE to twin)))
        assertNotEquals<Any>(s, "snapshot")
    }

    private val onecrl = seed.copy(generationId = "1700000000000", fromSeed = false, seedFormat = null)

    @Test
    fun `the path layer reads each L1 or L2 dataset with a generation and evidence, in rule precedence`() {
        val denylist = PathEvidence { _, _ -> listOf(null) }
        val oneCrl = PathEvidence { _, _ -> listOf("record") }
        val crlSet = PathEvidence { _, _ -> emptyList() }
        val s =
            GenerationSnapshot(
                1,
                mapOf(
                    Dataset.CRLSET to onecrl.copy(pathEvidence = crlSet),
                    Dataset.CRLITE to crlite,
                    Dataset.ONECRL to onecrl.copy(pathEvidence = oneCrl),
                    Dataset.DENYLIST to onecrl.copy(pathEvidence = denylist),
                    Dataset.INTERMEDIATES to onecrl.copy(preload = PreloadSet.build("1700000000000", emptyList(), 0)),
                ),
            )
        assertEquals(listOf(Dataset.DENYLIST, Dataset.ONECRL, Dataset.CRLSET), s.pathEvidence.keys.toList())
        assertEquals(listOf(oneCrl, crlSet), s.pathEvidence.values.drop(1))
        assertEquals(PATH_LAYER_RULES.keys.toList(), s.pathEvidence.keys.toList())
        assertEquals(listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET), PATH_LAYER_RULES.values.toList())
        assertEquals(Rule.PRECEDENCE.filter { it in PATH_LAYER_RULES.values }, PATH_LAYER_RULES.values.toList())
        for ((dataset, rule) in PATH_LAYER_RULES) assertEquals(dataset.name, rule.layer?.name, "$rule")
        // A dataset with no generation tests nothing, and an empty snapshot holds none.
        val pending = onecrl.copy(generationId = null, pending = true)
        assertEquals(emptyMap(), GenerationSnapshot(1, mapOf(Dataset.ONECRL to pending)).pathEvidence)
        assertEquals(emptyMap(), GenerationSnapshot(1, emptyMap()).pathEvidence)
    }

    @Test
    fun `evidence lives on its generation, so republishing keeps it and an install replaces it`() {
        val first = PathEvidence { _, _ -> listOf("a") }
        val datasets = mapOf(Dataset.CRLITE to crlite, Dataset.ONECRL to onecrl.copy(pathEvidence = first))
        val live = GenerationSnapshot(1, datasets)
        // What the loader does to republish (a CRLite install, the STALE gate opening): every other generation kept.
        val republished = GenerationSnapshot(2, live.datasets + (Dataset.CRLITE to crlite.copy(staleGateOpen = true)))
        assertEquals(mapOf(Dataset.ONECRL to first), republished.pathEvidence)
        val second = PathEvidence { _, _ -> listOf("b") }
        val installed =
            GenerationSnapshot(3, republished.datasets + (Dataset.ONECRL to onecrl.copy(pathEvidence = second)))
        assertEquals(mapOf(Dataset.ONECRL to second), installed.pathEvidence)
        assertNotEquals(republished.datasets, installed.datasets)
    }

    @Test
    fun `an L1 or L2 dataset carries evidence exactly when it has a generation, and no other dataset does`() {
        val evidence = PathEvidence { _, _ -> emptyList() }
        val preloaded = onecrl.copy(preload = PreloadSet.build("1700000000000", emptyList(), 0))
        for ((dataset, generation) in mapOf(Dataset.CRLITE to crlite, Dataset.INTERMEDIATES to preloaded)) {
            val thrown =
                assertFailsWith<IllegalArgumentException>("$dataset") {
                    GenerationSnapshot(1, mapOf(dataset to generation.copy(pathEvidence = evidence)))
                }
            assertTrue("is not an L1/L2 dataset" in thrown.message!!, thrown.message)
        }
        // The other way: an L1/L2 generation without evidence would test nothing, so it is refused.
        for (dataset in PATH_LAYER_RULES.keys) {
            val thrown =
                assertFailsWith<IllegalArgumentException>("$dataset") {
                    GenerationSnapshot(1, mapOf(dataset to onecrl))
                }
            assertTrue("without the path evidence" in thrown.message!!, thrown.message)
        }
        val none = onecrl.copy(generationId = null, pathEvidence = evidence)
        val thrown =
            assertFailsWith<IllegalArgumentException> { GenerationSnapshot(1, mapOf(Dataset.ONECRL to none)) }
        assertTrue("without a generation" in thrown.message!!)
    }
}
