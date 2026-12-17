// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.seed

import dev.revokt.seed.smoke.seedFormatOf
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** The smoke loads' read of the bundled `seed.json`'s format: the top-level integer member only. */
class SmokeSeedFormatTest {
    @Test
    fun `the top-level integer seedFormat is read, a nested one is skipped`() {
        assertEquals(1, seedFormatOf("""{"seedFormat":1,"channel":"COMPAT","recordsLastModified":5}"""))
        assertEquals(2, seedFormatOf("""{"channel":"COMPAT","seedFormat" : 2 }"""))
        // An ignored nested member naming seedFormat first, then the real one.
        assertEquals(1, seedFormatOf("""{"meta":{"seedFormat":2,"x":[{"seedFormat":2}]},"seedFormat":1}"""))
        assertEquals(1, seedFormatOf("""{"note":"a } { \" seedFormat","seedFormat":1}"""))
    }

    @Test
    fun `a wrong, missing, repeated or non-integer seedFormat is no format`() {
        for (json in listOf(
            """{"meta":{"seedFormat":2}}""",
            """{"seedFormat":2.5}""",
            """{"seedFormat":"2"}""",
            """{"seedFormat":2e0}""",
            """{"seedFormat":1,"seedFormat":2}""",
            """[{"seedFormat":1}]""",
            """{"seedFormat":1""",
            "",
        )) {
            assertNull(seedFormatOf(json), json)
        }
    }
}
