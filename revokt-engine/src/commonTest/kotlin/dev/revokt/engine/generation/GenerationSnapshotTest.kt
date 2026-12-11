// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.generation

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.Rule
import dev.revokt.engine.preload.PreloadSet
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** The internal generation snapshot (#120, spec §5.1 flow step 2): an immutable value the loader publishes. */
class GenerationSnapshotTest {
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
                null,
            )
        }
        val signed = polled.copy(signedTimestampMillis = 1_699_000_000_000)
        assertEquals(
            1_699_000_000_000,
            GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to signed), null)
                .datasets.values
                .single()
                .signedTimestamp,
        )
        assertFailsWith<IllegalArgumentException> {
            GenerationSnapshot(1, mapOf(Dataset.CRLITE to seed.copy(signedTimestampMillis = 1)), null)
        }
        // No generation: no signed <ts>, whatever its freshness.
        val none = signed.copy(generationId = null, preload = null)
        assertFailsWith<IllegalArgumentException> { GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to none), null) }
        GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to none.copy(signedTimestampMillis = null)), null)
    }

    @Test
    fun `a preload set is carried exactly by a live INTERMEDIATES generation, and is that generation's`() {
        val set = PreloadSet.build("1700000000000", emptyList(), 0)
        GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to onecrl.copy(preload = set)), null)
        val missing =
            assertFailsWith<IllegalArgumentException> {
                GenerationSnapshot(
                    1,
                    mapOf(Dataset.INTERMEDIATES to onecrl),
                    null,
                )
            }
        assertTrue("preload set" in missing.message!!, missing.message)
        for (dataset in listOf(Dataset.CRLITE, Dataset.ONECRL)) {
            val evidence = PathEvidence { _, _ -> emptyList() }.takeIf { dataset == Dataset.ONECRL }
            assertFailsWith<IllegalArgumentException>("$dataset") {
                GenerationSnapshot(1, mapOf(dataset to onecrl.copy(preload = set, pathEvidence = evidence)), null)
            }
        }
        // No generation, no set; and a set built for another generation is refused.
        val pending = onecrl.copy(generationId = null, pending = true)
        GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to pending), null)
        assertFailsWith<IllegalArgumentException> {
            GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to pending.copy(preload = set)), null)
        }
        val other = PreloadSet.build("1600000000000", emptyList(), 0)
        val thrown =
            assertFailsWith<IllegalArgumentException> {
                GenerationSnapshot(1, mapOf(Dataset.INTERMEDIATES to onecrl.copy(preload = other)), null)
            }
        assertTrue("another generation" in thrown.message!!, thrown.message)
    }

    @Test
    fun `a snapshot holds a read-only copy of its datasets and is a value`() {
        val given = mutableMapOf(Dataset.CRLITE to seed)
        val s = GenerationSnapshot(3, given, 1_800_000_000_000)
        given.clear()
        assertEquals(mapOf(Dataset.CRLITE to seed), s.datasets)
        @Suppress("UNCHECKED_CAST") // The check is that the read-only view cannot be cast back and changed.
        assertFailsWith<UnsupportedOperationException> {
            (s.datasets as MutableMap<Dataset, DatasetGeneration>).clear()
        }
        val same = GenerationSnapshot(3, mapOf(Dataset.CRLITE to seed), 1_800_000_000_000)
        assertEquals(s, same)
        assertEquals(s.hashCode(), same.hashCode())
        assertEquals(s.toString(), same.toString())
        assertNotEquals(s, GenerationSnapshot(4, s.datasets, s.coverageEndMillis))
        assertNotEquals(s, GenerationSnapshot(3, emptyMap(), s.coverageEndMillis))
        assertNotEquals(s, GenerationSnapshot(3, s.datasets, null))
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
                    Dataset.CRLITE to seed,
                    Dataset.ONECRL to onecrl.copy(pathEvidence = oneCrl),
                    Dataset.DENYLIST to onecrl.copy(pathEvidence = denylist),
                    Dataset.INTERMEDIATES to onecrl.copy(preload = PreloadSet.build("1700000000000", emptyList(), 0)),
                ),
                null,
            )
        assertEquals(listOf(Dataset.DENYLIST, Dataset.ONECRL, Dataset.CRLSET), s.pathEvidence.keys.toList())
        assertEquals(listOf(oneCrl, crlSet), s.pathEvidence.values.drop(1))
        assertEquals(PATH_LAYER_RULES.keys.toList(), s.pathEvidence.keys.toList())
        assertEquals(listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET), PATH_LAYER_RULES.values.toList())
        assertEquals(Rule.PRECEDENCE.filter { it in PATH_LAYER_RULES.values }, PATH_LAYER_RULES.values.toList())
        for ((dataset, rule) in PATH_LAYER_RULES) assertEquals(dataset.name, rule.layer?.name, "$rule")
        // A dataset with no generation tests nothing, and an empty snapshot holds none.
        val pending = onecrl.copy(generationId = null, pending = true)
        assertEquals(emptyMap(), GenerationSnapshot(1, mapOf(Dataset.ONECRL to pending), null).pathEvidence)
        assertEquals(emptyMap(), GenerationSnapshot(1, emptyMap(), null).pathEvidence)
    }

    @Test
    fun `evidence lives on its generation, so republishing keeps it and an install replaces it`() {
        val first = PathEvidence { _, _ -> listOf("a") }
        val datasets = mapOf(Dataset.CRLITE to seed, Dataset.ONECRL to onecrl.copy(pathEvidence = first))
        val live = GenerationSnapshot(1, datasets, null)
        // What the loader does to republish (a CRLite install, the STALE gate opening): every other generation kept.
        val crlite = GenerationSnapshot(2, live.datasets + (Dataset.CRLITE to seed.copy(staleGateOpen = true)), null)
        assertEquals(mapOf(Dataset.ONECRL to first), crlite.pathEvidence)
        val second = PathEvidence { _, _ -> listOf("b") }
        val installed =
            GenerationSnapshot(3, crlite.datasets + (Dataset.ONECRL to onecrl.copy(pathEvidence = second)), null)
        assertEquals(mapOf(Dataset.ONECRL to second), installed.pathEvidence)
        assertNotEquals(crlite.datasets, installed.datasets)
    }

    @Test
    fun `an L1 or L2 dataset carries evidence exactly when it has a generation, and no other dataset does`() {
        val evidence = PathEvidence { _, _ -> emptyList() }
        for (dataset in listOf(Dataset.CRLITE, Dataset.INTERMEDIATES)) {
            assertFailsWith<IllegalArgumentException>("$dataset") {
                GenerationSnapshot(1, mapOf(dataset to onecrl.copy(pathEvidence = evidence)), null)
            }
        }
        // The other way: an L1/L2 generation without evidence would test nothing, so it is refused.
        for (dataset in PATH_LAYER_RULES.keys) {
            val thrown =
                assertFailsWith<IllegalArgumentException>("$dataset") {
                    GenerationSnapshot(1, mapOf(dataset to onecrl), null)
                }
            assertTrue("without the path evidence" in thrown.message!!, thrown.message)
        }
        val none = onecrl.copy(generationId = null, pathEvidence = evidence)
        val thrown =
            assertFailsWith<IllegalArgumentException> { GenerationSnapshot(1, mapOf(Dataset.ONECRL to none), null) }
        assertTrue("without a generation" in thrown.message!!)
    }
}
