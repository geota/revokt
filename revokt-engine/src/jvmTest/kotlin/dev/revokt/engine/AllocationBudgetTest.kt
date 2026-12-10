// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine

import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** [AllocationBudget]'s own check (spec §6.5): budget enforcement and per-thread warm-up. */
class AllocationBudgetTest {
    private val budget = AllocationBudget(accepted = {}, rejected = {})

    @BeforeTest
    fun requireCounter() {
        assertTrue(AllocationBudget.supported, "spec §6.5 measures with HotSpot's per-thread allocation counter")
    }

    @Test
    fun `a stub allocating over its budget fails the check`() {
        val (result, bytes) = budget.allocated { ByteArray(64 * 1024) }
        assertEquals(64 * 1024, result.size)
        assertTrue(bytes >= 64 * 1024, "the counter saw $bytes bytes for a 64 KiB array")
        val error =
            assertFailsWith<AssertionError> {
                AllocationBudget.assertWithin("stub", listOf(AllocationBudget.Measured("stub-input", 16, bytes, 1024)))
            }
        assertTrue("stub-input" in error.message.orEmpty(), "the failure names the input: ${error.message}")
    }

    @Test
    fun `a stub within its budget passes`() {
        val (_, bytes) = budget.allocated { ByteArray(16) }
        AllocationBudget.assertWithin("stub", listOf(AllocationBudget.Measured("stub-input", 16, bytes, 64 * 1024)))
    }

    @Test
    fun `a missing counter is over budget`() {
        val measured = AllocationBudget.Measured("stub-input", 16, -1, 64 * 1024)
        assertTrue(measured.over)
        assertFailsWith<AssertionError> { AllocationBudget.assertWithin("stub", listOf(measured)) }
    }

    @Test
    fun `warm-up allocation is excluded and warm-up runs once per thread`() {
        // Keep the arrays reachable so the stub really allocates 1 MiB across the two warm-up decodes.
        val accepted = mutableListOf<ByteArray>()
        val rejected = mutableListOf<ByteArray>()
        val warmingBudget =
            AllocationBudget(
                accepted = { accepted.add(ByteArray(512 * 1024)) },
                rejected = { rejected.add(ByteArray(512 * 1024)) },
            )

        fun measure(): Long = warmingBudget.allocated { ByteArray(16) }.second

        fun assertWarmUps(expected: Int) {
            assertEquals(expected, accepted.size)
            assertEquals(expected, rejected.size)
        }

        repeat(2) {
            val bytes = measure()
            assertTrue(bytes in 0 until 64 * 1024L, "measured $bytes bytes including warm-up?")
            assertWarmUps(1)
        }

        val other = FutureTask { measure() }
        Thread(other).start()
        val bytes = other.get(10, TimeUnit.SECONDS)
        assertTrue(bytes in 0 until 64 * 1024L, "measured $bytes bytes on the new thread including warm-up?")
        assertWarmUps(2)
    }
}
