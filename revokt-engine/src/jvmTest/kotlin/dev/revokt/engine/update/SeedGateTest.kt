// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.engine.evaluate.served
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.store.UpdaterRecord
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Spec §8's seed `STALE` gate, per dataset ([openSeedGate]): a served seed generation's gate opens once `updater.json`
 * records a completed attempt at or after the seed's install, and nothing else is published.
 */
internal class SeedGateTest {
    private val installedAt = 1_000L

    private fun ref(generation: DatasetGeneration?): SnapshotRef =
        SnapshotRef(GenerationSnapshot(7, listOfNotNull(generation?.let { Dataset.CRLITE to it.served() }).toMap()))

    private fun seedGeneration(
        fromSeed: Boolean = true,
        open: Boolean = false,
        id: String? = "1",
    ) = DatasetGeneration(id, Freshness.SEED_SIGNED_TIME, fromSeed, 1, if (fromSeed) 1 else null, false, open)

    private fun attempt(at: Long?) = UpdaterRecord(seedInstalledAtMillis = installedAt, datasetLastAttemptAtMillis = at)

    @Test
    fun `a completed attempt at or after the seed's install opens the gate, generationEpoch++`() {
        for (at in listOf(installedAt, installedAt + 1)) {
            val ref = ref(seedGeneration())
            val handle = ref.snapshot.crlite
            ref.openSeedGate(Dataset.CRLITE, attempt(at))
            assertSame(handle, ref.snapshot.crlite, "republished, not prepared again")
            assertEquals(8, ref.snapshot.generationEpoch)
            assertTrue(
                ref.snapshot.datasets
                    .getValue(Dataset.CRLITE)
                    .staleGateOpen,
            )
        }
    }

    @Test
    fun `no attempt, an earlier one, no generation, one not from a seed or an open gate publishes nothing`() {
        val cases =
            listOf(
                ref(seedGeneration()) to attempt(null),
                ref(seedGeneration()) to attempt(installedAt - 1),
                ref(null) to attempt(installedAt),
                ref(seedGeneration(id = null)) to attempt(installedAt),
                ref(seedGeneration(fromSeed = false)) to attempt(installedAt),
                ref(seedGeneration(open = true)) to attempt(installedAt),
            )
        for ((ref, record) in cases) {
            val before = ref.snapshot
            ref.openSeedGate(Dataset.CRLITE, record)
            assertEquals(before, ref.snapshot, "$record")
        }
    }
}
