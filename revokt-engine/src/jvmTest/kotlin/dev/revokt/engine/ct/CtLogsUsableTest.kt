// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.RevoktPolicy
import dev.revokt.engine.evaluate.dataStates
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame

/** ct-logs.md "Freshness": the list is usable while its age is under 70 days ([GenerationSnapshot.usableCtLogs]). */
internal class CtLogsUsableTest {
    private val list = CtLogList(emptyMap())
    private val polled = 1_800_000_000_000
    private val limit = 70L * 24 * 60 * 60 * 1_000

    private fun generation(
        ctLogs: CtLogList?,
        polledAt: Long = polled,
    ): DatasetGeneration =
        DatasetGeneration(
            generationId = "1",
            freshness = Freshness.LAST_VERIFIED_POLL,
            fromSeed = false,
            sourceTimestampMillis = polledAt,
            seedFormat = null,
            pending = false,
            staleGateOpen = true,
            // The signed <ts> is far older than the limit: the age never reads it.
            signedTimestampMillis = 1,
            ctLogs = ctLogs,
        )

    private val snapshot = GenerationSnapshot(1, mapOf(Dataset.CT_LOGS to generation(list)))

    @Test
    fun `fixture (ct4) the list is usable one millisecond under 70 days and not at exactly 70`() {
        assertSame(list, snapshot.usableCtLogs(polled))
        assertSame(list, snapshot.usableCtLogs(polled + limit - 1))
        assertNull(snapshot.usableCtLogs(polled + limit))
        assertNull(snapshot.usableCtLogs(Long.MAX_VALUE))
    }

    @Test
    fun `fixture (ct4) a clock behind the last verified poll gives age 0`() {
        assertSame(list, snapshot.usableCtLogs(polled - 1))
        assertSame(list, snapshot.usableCtLogs(Long.MIN_VALUE))
    }

    @Test
    fun `fixture (ct4) an age past what a Long holds is no young one`() {
        for ((polledAt, now, usable) in listOf(
            Triple(Long.MIN_VALUE, polled, false),
            Triple(Long.MIN_VALUE, Long.MAX_VALUE, false),
            Triple(-1L, Long.MAX_VALUE, false),
            Triple(Long.MAX_VALUE, Long.MIN_VALUE, true),
            Triple(Long.MIN_VALUE, Long.MIN_VALUE, true),
        )) {
            val held = GenerationSnapshot(1, mapOf(Dataset.CT_LOGS to generation(list, polledAt)))
            assertEquals(usable, held.usableCtLogs(now) != null, "$polledAt $now")
            val age = dataStates(held, RevoktPolicy.DEFAULT.form, now).getValue(Dataset.CT_LOGS).ageMillis
            assertEquals(usable, age == 0L, "$polledAt $now: $age")
        }
    }

    @Test
    fun `fixture (ct4) no list is usable without a generation, and an unusable list stays the generation`() {
        val none = DatasetGeneration(null, null, false, null, null, true, false)
        assertNull(GenerationSnapshot(1, mapOf(Dataset.CT_LOGS to none)).usableCtLogs(polled))
        assertNull(GenerationSnapshot(1, emptyMap()).usableCtLogs(polled))
        assertEquals("1", snapshot.datasets.getValue(Dataset.CT_LOGS).generationId)
    }

    @Test
    fun `fixture (ct4) a live CT_LOGS generation carries its list, and nothing else does`() {
        assertFailsWith<IllegalArgumentException> {
            GenerationSnapshot(1, mapOf(Dataset.CT_LOGS to generation(null)))
        }
        val other = generation(list)
        assertFailsWith<IllegalArgumentException> { GenerationSnapshot(1, mapOf(Dataset.CRLSET to other)) }
        val none = DatasetGeneration(null, null, false, null, null, false, false, ctLogs = list)
        assertFailsWith<IllegalArgumentException> { GenerationSnapshot(1, mapOf(Dataset.CT_LOGS to none)) }
    }
}
