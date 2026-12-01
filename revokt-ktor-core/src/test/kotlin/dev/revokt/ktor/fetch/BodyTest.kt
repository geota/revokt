// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.ktor.fetch

import org.junit.jupiter.api.Timeout
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.util.zip.GZIPOutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The body decoder (spec §3 `FetchResponse`: stop at `maxBodyBytes`, after inflating, and throw). */
@Timeout(60)
class BodyTest {
    /** An endless stream of zeros that counts what it hands out and fails far past any cap. */
    private class Endless(
        private val onRead: (Int) -> Unit = {},
    ) : InputStream() {
        var produced = 0L
        var reads = 0

        override fun read(): Int = throw AssertionError("single-byte reads are not expected")

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            reads++
            onRead(reads)
            if (produced > 1 shl 20) throw AssertionError("read far past the cap")
            b.fill(0, off, off + len)
            produced += len
            return len
        }
    }

    private fun gzip(bytes: ByteArray): ByteArray =
        ByteArrayOutputStream().also { out -> GZIPOutputStream(out).use { it.write(bytes) } }.toByteArray()

    @Test
    fun `readCapped asks for at most one byte past the cap, and the cap itself is not over it`() {
        val endless = Endless()
        assertFailsWith<BodyOverCapException> { readCapped(endless, 10_000) }
        assertEquals(10_001, endless.produced)
        assertEquals(4096, readCapped(ByteArrayInputStream(ByteArray(4096)), 4096).size)
        assertFailsWith<BodyOverCapException> { readCapped(Endless(), 0) }
    }

    @Test
    fun `readCapped stops at the first read after an interrupt and keeps the flag`() {
        val interrupting = Endless { reads -> if (reads == 2) Thread.currentThread().interrupt() }
        try {
            assertFailsWith<InterruptedIOException> { readCapped(interrupting, 1L shl 30) }
            assertTrue(Thread.currentThread().isInterrupted)
            assertEquals(2, interrupting.reads)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `a gzip body is inflated under the cap, and one inflating past it throws`() {
        val body = ByteArray(50_000) { (it % 7).toByte() }
        assertContentEquals(body, readBody(ByteArrayInputStream(gzip(body)), gzip = true, maxBodyBytes = 50_000))
        assertFailsWith<BodyOverCapException> {
            readBody(ByteArrayInputStream(gzip(body)), gzip = true, maxBodyBytes = 49_999)
        }
        // An empty body that names gzip (a 304 or 204) decodes to nothing.
        assertEquals(0, readBody(ByteArrayInputStream(ByteArray(0)), gzip = true, maxBodyBytes = 10).size)
    }

    @Test
    fun `Content-Encoding is read as gzip, identity or refused`() {
        fun headers(vararg values: String) = mapOf("content-encoding" to values.toList()).entries
        assertFalse(isGzip(emptyMap<String, List<String>>().entries))
        assertFalse(isGzip(headers("identity")))
        assertTrue(isGzip(headers("gzip")))
        assertTrue(isGzip(headers("X-GZIP")))
        assertTrue(isGzip(headers("identity, gzip")))
        assertFailsWith<IOException> { isGzip(headers("br")) }
        assertFailsWith<IOException> { isGzip(headers("gzip, gzip")) }
        assertFailsWith<IOException> { isGzip(headers("deflate")) }
        assertTrue(describesEncodedBody("content-length") && describesEncodedBody("Content-Encoding"))
        assertFalse(describesEncodedBody("ETag"))
    }
}
