// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import dev.revokt.Dataset
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.runtime.DenylistStep
import dev.revokt.engine.update.SnapshotRef
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DenylistStepTest {
    private val snapshot = SnapshotRef(empty(0))
    private val step = DenylistStep(snapshot, { _, _, _ -> }, ::empty)
    private val warnings = mutableListOf<String>()

    private fun empty(epoch: Long) = GenerationSnapshot(epoch, emptyMap(), null)

    @Test
    fun `only a completed load outcome latches the step`() {
        var attempts = 0
        assertFailsWith<IllegalStateException> {
            step.start({
                attempts++
                error("incomplete")
            }, warnings::add)
        }
        val file = DenylistFile.parse(TestDenylist.json().encodeToByteArray())
        step.start({
            attempts++
            DenylistLoad.Loaded(file)
        }, warnings::add)
        step.start({
            attempts++
            DenylistLoad.Absent
        }, warnings::add)
        assertEquals(2, attempts)
        assertEquals(file.date, snapshot.snapshot.datasets[Dataset.DENYLIST]?.generationId)
        assertTrue(step.hasSource())
        assertEquals(emptyList(), warnings)
    }

    @Test
    fun `completed absent and unreadable outcomes are distinct`() {
        step.start({ DenylistLoad.Absent }, warnings::add)
        assertFalse(step.hasSource())
        val other = DenylistStep(snapshot, { _, _, _ -> }, ::empty)
        other.start({ DenylistLoad.Unreadable("test") }, warnings::add)
        assertTrue(other.hasSource())
        assertEquals(1, warnings.size)
    }
}
