// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import dev.revokt.Dataset
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.runtime.DenylistStep
import dev.revokt.engine.update.SnapshotRef
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class DenylistStepTest {
    private val snapshot = SnapshotRef(empty(0))
    private val warnings = mutableListOf<String>()
    private val step = DenylistStep(snapshot, { _, _, _ -> }, ::empty, warnings::add)

    private fun empty(epoch: Long) = GenerationSnapshot(epoch, emptyMap(), null)

    @Test
    fun `only a completed load outcome latches the step`() {
        var attempts = 0
        assertFailsWith<IllegalStateException> {
            step.start({
                attempts++
                error("incomplete")
            })
        }
        val file = DenylistFile.parse(TestDenylist.json().encodeToByteArray())
        step.start({
            attempts++
            DenylistLoad.Loaded(file)
        })
        step.start({
            attempts++
            DenylistLoad.Absent
        })
        assertEquals(2, attempts)
        assertEquals(file.date, snapshot.snapshot.datasets[Dataset.DENYLIST]?.generationId)
        assertTrue(step.hasSource())
        assertEquals(emptyList(), warnings)
    }

    @Test
    fun `a completed generation is retained and visible when it is reported`() {
        var reportedSource = false
        var reportedGeneration: DatasetGeneration? = null
        var reportedSnapshot: DatasetGeneration? = null
        lateinit var reporting: DenylistStep
        reporting =
            DenylistStep(snapshot, { _, _, _ ->
                reportedSource = reporting.hasSource()
                reportedGeneration = reporting.generation
                reportedSnapshot = snapshot.snapshot.datasets[Dataset.DENYLIST]
            }, ::empty, warnings::add)
        val file = DenylistFile.parse(TestDenylist.json().encodeToByteArray())
        reporting.start { DenylistLoad.Loaded(file) }
        val retained = assertNotNull(reportedGeneration)
        assertTrue(reportedSource)
        assertSame(retained, reportedSnapshot)
        reporting.clear()
        assertSame(retained, snapshot.snapshot.datasets[Dataset.DENYLIST])
    }

    @Test
    fun `an unreadable outcome records the warning before reporting`() {
        var reportedSource = false
        var warningsAtReport = 0
        lateinit var reporting: DenylistStep
        reporting =
            DenylistStep(snapshot, { _, _, _ ->
                reportedSource = reporting.hasSource()
                warningsAtReport = warnings.size
            }, ::empty, warnings::add)
        reporting.start { DenylistLoad.Unreadable("test") }
        assertTrue(reportedSource)
        assertEquals(1, warningsAtReport)
        assertEquals(emptyMap(), snapshot.snapshot.datasets)
    }

    @Test
    fun `completed absent and unreadable outcomes are distinct`() {
        step.start { DenylistLoad.Absent }
        assertFalse(step.hasSource())
        val other = DenylistStep(snapshot, { _, _, _ -> }, ::empty, warnings::add)
        other.start { DenylistLoad.Unreadable("test") }
        assertTrue(other.hasSource())
        assertEquals(1, warnings.size)
    }
}
