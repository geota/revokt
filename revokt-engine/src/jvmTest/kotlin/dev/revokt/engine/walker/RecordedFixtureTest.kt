// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.RevoktInternalApi
import dev.revokt.testing.RecordedFixtures
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * revokt-testing's recorded walker fixtures (spec §3, spec §9 "Walker fixtures", #391) against revokt's own walker:
 * every case of every recorded row, its Walk column in the walker-only harness and its PathStatus and PathReason in the
 * harness's decision with the fallback disabled. [WalkerFixtureTest] and [WalkerDecisionTest] run the same rows one
 * test per row id, with the decision columns revokt-testing does not record.
 */
@OptIn(RevoktInternalApi::class)
@Timeout(60)
class RecordedFixtureTest {
    @Test
    fun `every recorded row's Walk column holds on the real walker`() {
        val rows = RecordedFixtures.all()
        assertTrue(rows.size > 100, "${rows.size} recorded cases")
        for (r in rows) WalkerHarness.check(fromRecorded(r))
    }

    @Test
    fun `every recorded row's PathStatus and PathReason are the harness decision's with the fallback disabled`() {
        val wrong =
            RecordedFixtures.all().mapNotNull { r ->
                val d = WalkerHarness.decide(fromRecorded(r), fallback = null)
                val got = d.path.status to d.path.reason
                if (got ==
                    (r.pathStatus to r.pathReason)
                ) {
                    null
                } else {
                    "$r: recorded ${r.pathStatus}/${r.pathReason}, got $got"
                }
            }
        assertEquals(emptyList(), wrong)
    }

    @Test
    fun `the recorded rows are the walker table's rows less (j) and (j2)`() {
        val expected =
            listOf(
                "a",
                "b",
                "c",
                "d",
                "e",
                "f",
                "g",
                "h",
                "i",
                "k",
                "k2",
                "l",
                "m",
                "n",
                "o",
                "p",
                "q",
                "r",
                "s1",
                "s2",
                "t",
                "v",
                "v2",
                "w",
                "y",
                "y2",
                "z",
                "aa",
                "ac",
                "ad",
                "ae",
                "af",
                "ah",
                "ai",
                "aj",
                "aq",
                "ar",
                "as",
                "at",
                "au",
                "av",
                "aw",
            )
        assertEquals(expected, RecordedFixtures.ids)
        assertEquals(RecordedFixtures.ids, RecordedFixtures.all().map { it.id }.distinct())
    }
}
