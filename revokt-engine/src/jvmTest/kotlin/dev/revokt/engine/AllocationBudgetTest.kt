// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** [AllocationBudget]'s own check (#114): a stub that allocates past its budget fails it, one within passes. */
class AllocationBudgetTest {
    private val budget = AllocationBudget(accepted = {}, rejected = {})

    @Test
    fun `a stub allocating over its budget fails the check`() {
        AllocationBudget.assumeSupported()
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
        AllocationBudget.assumeSupported()
        val (_, bytes) = budget.allocated { ByteArray(16) }
        AllocationBudget.assertWithin("stub", listOf(AllocationBudget.Measured("stub-input", 16, bytes, 64 * 1024)))
    }
}
