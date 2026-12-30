// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp.fetch

import dev.revokt.FetchResponse
import okhttp3.Response
import okio.Buffer
import okio.BufferedSource
import okio.GzipSource
import okio.buffer
import java.io.IOException
import java.io.InterruptedIOException
import java.util.Locale

/** Throws `InterruptedIOException` when this thread is interrupted, leaving the flag set (spec §3 `HttpFetcher`). */
internal fun throwIfInterrupted() {
    if (Thread.currentThread().isInterrupted) throw InterruptedIOException("fetch interrupted")
}

/** The decoded body of a response is longer than the request's `maxBodyBytes` (spec §3 `FetchResponse`). */
internal class BodyOverCapException(
    maxBodyBytes: Long,
) : IOException("the decoded body exceeds maxBodyBytes ($maxBodyBytes)")

/**
 * [response] as a [FetchResponse]: its status, its headers in order, and its whole body read under [maxBodyBytes].
 *
 * OkHttp inflates a gzip body itself when it asked for gzip, and then drops `Content-Encoding` and `Content-Length`. A
 * body still marked `gzip` (an interceptor of the base client set `Accept-Encoding`, so OkHttp left it encoded) is
 * inflated here, and those two headers dropped the same way. An absent or `identity` encoding is read as is; any other
 * throws, since the request asked for gzip only. Throws [BodyOverCapException] past [maxBodyBytes] decoded bytes.
 */
internal fun decoded(
    response: Response,
    maxBodyBytes: Long,
): FetchResponse {
    val encodings =
        response
            .headers("Content-Encoding")
            .flatMap { it.split(',') }
            .map { it.trim().lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() && it != "identity" }
    val inflate =
        when {
            encodings.isEmpty() -> false
            encodings == listOf("gzip") || encodings == listOf("x-gzip") -> true
            else -> throw IOException("unsupported Content-Encoding $encodings: the fetcher asks for gzip only")
        }
    val builder = FetchResponse.Builder().status(response.code)
    val headers = response.headers
    for (i in 0 until headers.size) {
        val name = headers.name(i)
        val described =
            name.equals("Content-Encoding", ignoreCase = true) || name.equals("Content-Length", ignoreCase = true)
        // After inflating, the two headers describe bytes the caller never sees.
        if (!(inflate && described)) builder.addHeader(name, headers.value(i))
    }
    val source = response.body?.source() ?: return builder.build()
    // A 304 or 204 that names gzip has no body to inflate.
    val body = if (inflate && !source.exhausted()) GzipSource(source).buffer() else source
    return builder.body(readCapped(body, maxBodyBytes)).build()
}

/**
 * Reads [source] to its end, throwing [BodyOverCapException] once it yields more than [maxBodyBytes] bytes. It asks
 * [source] for at most one byte past the cap and never holds more than that: the gzip bomb rule (spec §3
 * `FetchResponse`, "stops at maxBodyBytes while inflating and throws"). A buffered decoder can run ahead of what is
 * asked by its own buffer, one okio segment (8 KiB). Checks for an interrupt before each read.
 */
internal fun readCapped(
    source: BufferedSource,
    maxBodyBytes: Long,
): ByteArray {
    // A ByteArray holds at most Int.MAX_VALUE - 8 bytes on HotSpot; a larger cap is that.
    val cap = minOf(maxBodyBytes, MAX_ARRAY.toLong())
    val out = Buffer()
    while (true) {
        throwIfInterrupted()
        // One byte past the cap is enough to know the body is over it.
        val want = minOf(CHUNK, cap - out.size + 1)
        if (source.read(out, want) < 0) return out.readByteArray()
        if (out.size > cap) throw BodyOverCapException(maxBodyBytes)
    }
}

private const val CHUNK = 8192L
private const val MAX_ARRAY = Int.MAX_VALUE - 8
