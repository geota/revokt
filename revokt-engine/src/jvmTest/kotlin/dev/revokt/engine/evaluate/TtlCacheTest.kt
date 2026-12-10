// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TestTimeSource

/** The acceptance memo's absolute TTL (spec §5.1 flow step 1). */
class TtlCacheTest {
    private val time = TestTimeSource()

    @Test
    fun `a TtlCache entry is absolute from insertion`() {
        val cache = TtlCache<String, String>(2, 10.milliseconds, time)
        cache.put("a", "1")
        time += 5.milliseconds
        assertEquals("1", cache["a"])
        time += 5.milliseconds
        assertNull(cache["a"])
        cache.put("a", "2")
        assertEquals("2", cache["a"], "a put after expiry replaces it with a fresh entry")
        assertEquals(1, cache.size)
    }
}
