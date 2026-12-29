// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import dev.revokt.Dataset
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.runtime.BundledStep
import dev.revokt.engine.update.SnapshotRef
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class DenylistStepTest {
    private val snapshot = SnapshotRef(empty(0))
    private val warnings = mutableListOf<String>()
    private val step = BundledStep(DenylistLoader, snapshot, { _, _, _ -> }, ::empty, warnings::add)

    private fun empty(epoch: Long) = GenerationSnapshot(epoch, emptyMap())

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
            BundledLoad.Loaded(file)
        })
        step.start({
            attempts++
            BundledLoad.Absent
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
        lateinit var reporting: BundledStep<DenylistFile>
        reporting =
            BundledStep(DenylistLoader, snapshot, { _, _, _ ->
                reportedSource = reporting.hasSource()
                reportedGeneration = reporting.generation
                reportedSnapshot = snapshot.snapshot.datasets[Dataset.DENYLIST]
            }, ::empty, warnings::add)
        val file = DenylistFile.parse(TestDenylist.json().encodeToByteArray())
        reporting.start { BundledLoad.Loaded(file) }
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
        lateinit var reporting: BundledStep<DenylistFile>
        reporting =
            BundledStep(DenylistLoader, snapshot, { _, _, _ ->
                reportedSource = reporting.hasSource()
                warningsAtReport = warnings.size
            }, ::empty, warnings::add)
        reporting.start { BundledLoad.Unreadable("test") }
        assertTrue(reportedSource)
        assertEquals(1, warningsAtReport)
        assertEquals(emptyMap(), snapshot.snapshot.datasets)
    }

    @Test
    fun `completed failures are retained across subsequent start attempts`() {
        for (outcome in listOf(BundledLoad.Absent, BundledLoad.Unreadable("test"))) {
            val recorded = mutableListOf<String>()
            val retried = BundledStep(DenylistLoader, snapshot, { _, _, _ -> }, ::empty, recorded::add)
            retried.start { outcome }
            retried.start { error("must not read again") }
            assertNull(retried.generation)
            assertNull(snapshot.snapshot.pathEvidence[Dataset.DENYLIST])
            assertEquals(outcome != BundledLoad.Absent, retried.hasSource())
            assertEquals(if (outcome == BundledLoad.Absent) 0 else 1, recorded.size)
        }
    }

    @Test
    fun `unreadable read errors never send input contents to the logger`() {
        val secret = "private input"
        val logs = mutableListOf<Pair<String, Throwable?>>()
        val reporting =
            BundledStep(
                DenylistLoader,
                snapshot,
                { _, message, cause -> logs += message to cause },
                ::empty,
                warnings::add,
            )
        reporting.start {
            DenylistLoader.read({ throw java.io.IOException(secret, IllegalStateException(secret)) })
        }
        assertEquals(1, warnings.size)
        assertEquals(1, logs.size)
        assertFalse(secret in warnings.single())
        assertFalse(secret in logs.single().first)
        assertTrue("read threw java.io.IOException" in logs.single().first)
        assertNull(logs.single().second)
    }

    @Test
    fun `completed absent and unreadable outcomes are distinct`() {
        step.start { BundledLoad.Absent }
        assertFalse(step.hasSource())
        val other = BundledStep(DenylistLoader, snapshot, { _, _, _ -> }, ::empty, warnings::add)
        other.start { BundledLoad.Unreadable("test") }
        assertTrue(other.hasSource())
        assertEquals(1, warnings.size)
    }
}
