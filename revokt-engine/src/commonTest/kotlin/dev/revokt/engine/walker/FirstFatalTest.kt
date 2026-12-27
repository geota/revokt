// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** [firstFatal] and [afterThrow]: only a throw that is not fatal gives way to a later fatal error (#576). */
class FirstFatalTest {
    private val plain = IllegalStateException("plain")
    private val fatal = OutOfMemoryError("fatal")
    private val later = OutOfMemoryError("later")

    @Test
    fun `a step that ends normally leaves the earlier fatal error, or none`() {
        assertNull(firstFatal(null) {})
        assertNull(firstFatal(plain) {})
        assertSame(fatal, firstFatal(fatal) {})
    }

    @Test
    fun `an earlier fatal error keeps whatever the step throws as suppressed`() {
        assertSame(fatal, firstFatal(fatal) { throw plain })
        assertSame(fatal, firstFatal(fatal) { throw later })
        assertEquals(listOf(plain, later), fatal.suppressedExceptions)
    }

    @Test
    fun `a step's fatal error takes over from none and from a throw that is not fatal`() {
        assertSame(later, firstFatal(null) { throw later })
        assertTrue(later.suppressedExceptions.isEmpty())
        assertSame(later, firstFatal(plain) { throw later })
        assertEquals(listOf<Throwable>(plain), later.suppressedExceptions)
    }

    @Test
    fun `the same error thrown again is not suppressed in itself`() {
        assertSame(fatal, firstFatal(fatal) { throw fatal })
        assertTrue(fatal.suppressedExceptions.isEmpty())
    }

    @Test
    fun `a step's throw that is not fatal propagates when no fatal error came before it`() {
        assertSame(plain, assertFailsWith<IllegalStateException> { firstFatal(null) { throw plain } })
    }

    @Test
    fun `recording that runs out of memory never replaces a fatal error, and is kept over one that is not`() {
        val recording = OutOfMemoryError("recording")
        assertSame(fatal, keepFirst(fatal, later) { _, _ -> throw recording })
        assertSame(recording, keepFirst(plain, IllegalStateException("other")) { _, _ -> throw recording })
        assertSame(plain, keepFirst(plain, fatal) { _, _ -> error("recording") })
        assertSame(plain, keepFirst(plain, plain) { _, _ -> throw recording })
    }

    @Test
    fun `afterThrow throws only a fatal error that is the first`() {
        afterThrow(null) {}
        afterThrow(fatal) { throw later }
        assertSame(later, assertFailsWith<OutOfMemoryError> { afterThrow(plain) { throw later } })
    }
}
