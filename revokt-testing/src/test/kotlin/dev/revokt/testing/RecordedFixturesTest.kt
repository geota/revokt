// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktTestingApi
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The recorded walker fixtures and their Walk column grammar (spec §3, spec §9 "Walker fixtures"). revokt-engine's
 * `RecordedFixtureTest` runs every row against the real walker; this checks the records themselves.
 */
@OptIn(RevoktTestingApi::class)
@Timeout(60)
class RecordedFixturesTest {
    @Test
    fun `every row's Walk column parses and renders back to the same string`() {
        val rows = RecordedFixtures.all()
        assertTrue(rows.isNotEmpty())
        for (r in rows) assertEquals(r.walk, WalkColumn.parse(r.walk).render(), "$r")
    }

    @Test
    fun `the grammar renders every field in its fixed order`() {
        val column =
            WalkColumn(
                WalkColumn.Kind.FOUND,
                path = listOf("L", "I", "R"),
                leafKey = "ab".repeat(32),
                unsupportedOids = setOf("1.3.6.1.4.1.99999.91.12", "1.3.6.1.4.1.99999.91.11"),
                verifications = 3,
                maxVerifications = 4,
                candidatesExplored = 5,
            )
        val text =
            "Found(L→I→R) leafKey=${"ab".repeat(32)} " +
                "unsupportedOids=[1.3.6.1.4.1.99999.91.11,1.3.6.1.4.1.99999.91.12] " +
                "verifications=3 maxVerifications=4 candidatesExplored=5"
        assertEquals(text, column.render())
        assertEquals(column, WalkColumn.parse(text))
        assertEquals("NotFound(UNANCHORED)", WalkColumn.notFound(PathReason.UNANCHORED).render())
        assertEquals("Budget candidatesExplored=256", WalkColumn.budget().copy(candidatesExplored = 256).render())
        assertEquals("Found", WalkColumn(WalkColumn.Kind.FOUND).render())
    }

    @Test
    fun `the parser rejects every string that is not exactly what render writes`() {
        val malformed =
            listOf(
                "",
                "found(L→I)",
                "Found()",
                "Found(L→→I)",
                "Found(L I)",
                "Found(L→I",
                "NotFound",
                "NotFound()",
                "NotFound(NO_SUCH_REASON)",
                "NotFound(EXPLORATION_BUDGET)",
                "Budget(L)",
                "Budget verifications=1 verifications=1",
                "Budget candidatesExplored=1 verifications=1",
                "Budget verification=1",
                "Budget verifications=-1",
                "Budget verifications=01",
                "Budget verifications=x",
                "Budget verifications",
                "Budget  verifications=1",
                "Budget verifications=1 ",
                "Budget unsupportedOids=[]",
                "Budget unsupportedOids=[1.2.3,1.2.2]",
                "Budget unsupportedOids=1.2.3",
                "Budget unsupportedOids=[not.an.oid]",
                "Budget leafKey=AB",
                "Found(L) leafKey=${"AB".repeat(32)}",
                "Found(L→I) candidatesExplored=2 extra=1",
            )
        for (text in malformed) {
            assertFailsWith<IllegalArgumentException>("'$text' must not parse") { WalkColumn.parse(text) }
        }
    }

    @Test
    fun `the rows are built afresh and alike on every call, and every id has a case`() {
        assertEquals(RecordedFixtures.all(), RecordedFixtures.all())
        assertEquals(RecordedFixtures.ids.flatMap { RecordedFixtures.row(it) }, RecordedFixtures.all())
        for (id in RecordedFixtures.ids) assertTrue(RecordedFixtures.row(id).isNotEmpty(), "row ($id)")
        assertFailsWith<IllegalArgumentException> { RecordedFixtures.row("j") }
    }

    @Test
    fun `a record names its certificates, copies its bytes and states a reason that explains its status`() {
        val r = RecordedFixtures.row("a").single()
        assertEquals(listOf("L", "F", "I"), r.presented.map(r::label))
        assertEquals(listOf("R"), r.snapshot.map(r::label))
        assertEquals("Found(L→I→R) verifications=3 candidatesExplored=3", r.walk)
        assertEquals(PathStatus.FOUND, r.pathStatus)
        assertEquals(null, r.pathReason)
        assertEquals(emptyList(), r.preload)
        r.presented[0][0] = 0
        assertContentEquals(RecordedFixtures.row("a").single().presented[0], r.presented[0])
        assertEquals("walker (a)", r.toString())
        for (f in RecordedFixtures.all()) {
            f.pathReason?.let { assertEquals(f.pathStatus, it.status, "$f") }
        }
    }
}
