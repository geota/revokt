// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp.fetch

import okio.Buffer
import okio.Source
import okio.Timeout
import okio.buffer
import java.io.InterruptedIOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** `readCapped` over sources that never end (spec §3 `FetchResponse`: stop at `maxBodyBytes` and throw). */
class BodyTest {
    /** An endless source of zeros that counts the bytes it hands out and fails far past any cap. */
    private class Endless(
        private val onRead: (Int) -> Unit = {},
    ) : Source {
        var produced = 0L
        var reads = 0

        override fun read(
            sink: Buffer,
            byteCount: Long,
        ): Long {
            reads++
            onRead(reads)
            if (produced > 1 shl 20) throw AssertionError("read far past the cap")
            sink.write(ByteArray(byteCount.toInt()))
            produced += byteCount
            return byteCount
        }

        override fun timeout(): Timeout = Timeout.NONE

        override fun close() = Unit
    }

    @Test
    fun `readCapped asks for at most one byte past the cap, and the cap itself is not over it`() {
        val endless = Endless()
        // The buffered source runs ahead of what readCapped asks by at most one okio segment.
        assertFailsWith<BodyOverCapException> { readCapped(endless.buffer(), 10_000) }
        assertTrue(endless.produced <= 10_001 + 8192, "read ${endless.produced} bytes for a cap of 10 000")
        val exact = Buffer().write(ByteArray(4096))
        assertEquals(4096, readCapped(exact, 4096).size)
        val zero = Endless()
        assertFailsWith<BodyOverCapException> { readCapped(zero.buffer(), 0) }
    }

    @Test
    fun `readCapped stops at the first read after an interrupt and keeps the flag`() {
        // The interrupt lands while the body is being read, as the engine's cancel(true) does.
        val interrupting = Endless { reads -> if (reads == 2) Thread.currentThread().interrupt() }
        try {
            assertFailsWith<InterruptedIOException> { readCapped(interrupting.buffer(), 1L shl 30) }
            assertTrue(Thread.currentThread().isInterrupted)
            assertEquals(2, interrupting.reads)
        } finally {
            Thread.interrupted()
        }
    }
}
