// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.ktor.fetch

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.io.PushbackInputStream
import java.util.Locale
import java.util.zip.GZIPInputStream

/** The fetch's thread was interrupted; the fetcher leaves the interrupt flag set (spec §3 `HttpFetcher`). */
internal class FetchInterrupted : InterruptedIOException("fetch interrupted")

/** Throws [FetchInterrupted] when this thread is interrupted, leaving the flag set (spec §3 `HttpFetcher`). */
internal fun throwIfInterrupted() {
    if (Thread.currentThread().isInterrupted) throw FetchInterrupted()
}

/** The decoded body of a response is longer than the request's `maxBodyBytes` (spec §3 `FetchResponse`). */
internal class BodyOverCapException(
    maxBodyBytes: Long,
) : IOException("the decoded body exceeds maxBodyBytes ($maxBodyBytes)")

/**
 * Whether a response whose headers are [headers] (name, values) carries a gzip body: false for an absent or `identity`
 * `Content-Encoding`, true for `gzip` or `x-gzip`; any other encoding throws, since the fetcher asked for gzip only.
 */
internal fun isGzip(headers: Iterable<Map.Entry<String, List<String>>>): Boolean {
    val encodings =
        headers
            .filter { (name, _) -> name.equals("Content-Encoding", ignoreCase = true) }
            .flatMap { (_, values) -> values.flatMap { it.split(',') } }
            .map { it.trim().lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() && it != "identity" }
    return when {
        encodings.isEmpty() -> false
        encodings == listOf("gzip") || encodings == listOf("x-gzip") -> true
        else -> throw IOException("unsupported Content-Encoding $encodings: the fetcher asks for gzip only")
    }
}

/**
 * Whether [name] is a header that describes the encoded body, `Content-Encoding` or `Content-Length`: after inflating
 * they describe bytes the caller never sees, so they are dropped.
 */
internal fun describesEncodedBody(name: String): Boolean =
    name.equals("Content-Encoding", ignoreCase = true) || name.equals("Content-Length", ignoreCase = true)

/**
 * Reads [raw] whole, inflated when [gzip], and closes it; throws [BodyOverCapException] past [maxBodyBytes] decoded
 * bytes, having read at most one byte more than that from the decoder. An empty gzip body (a 304 or 204 that names
 * gzip) decodes to nothing.
 */
internal fun readBody(
    raw: InputStream,
    gzip: Boolean,
    maxBodyBytes: Long,
): ByteArray =
    raw.use {
        if (gzip) gunzip(it).use { decoded -> readCapped(decoded, maxBodyBytes) } else readCapped(it, maxBodyBytes)
    }

/** A gzip decoder over [raw]; an empty body decodes to nothing. */
private fun gunzip(raw: InputStream): InputStream {
    val peek = PushbackInputStream(raw, 1)
    val first = peek.read()
    if (first < 0) return ByteArrayInputStream(ByteArray(0))
    peek.unread(first)
    return GZIPInputStream(peek)
}

/**
 * Reads [input] to its end, throwing [BodyOverCapException] once it yields more than [maxBodyBytes] bytes. It never
 * asks [input] for more than one byte past the cap, and never buffers more than the cap: the gzip bomb rule (spec §3
 * `FetchResponse`, "stops at maxBodyBytes while inflating and throws"). Checks for an interrupt before each read.
 */
internal fun readCapped(
    input: InputStream,
    maxBodyBytes: Long,
): ByteArray {
    // A ByteArray holds at most Int.MAX_VALUE - 8 bytes on HotSpot; a larger cap is that.
    val cap = minOf(maxBodyBytes, MAX_ARRAY.toLong())
    val out = ByteArrayOutputStream(minOf(cap, INITIAL.toLong()).toInt())
    val buffer = ByteArray(CHUNK)
    var total = 0L
    while (true) {
        throwIfInterrupted()
        // One byte past the cap is enough to know the body is over it.
        val want = minOf(buffer.size.toLong(), cap - total + 1).toInt()
        val n = input.read(buffer, 0, want)
        if (n < 0) return out.toByteArray()
        if (total + n > cap) throw BodyOverCapException(maxBodyBytes)
        out.write(buffer, 0, n)
        total += n
    }
}

private const val CHUNK = 8192
private const val INITIAL = 64 * 1024
private const val MAX_ARRAY = Int.MAX_VALUE - 8
