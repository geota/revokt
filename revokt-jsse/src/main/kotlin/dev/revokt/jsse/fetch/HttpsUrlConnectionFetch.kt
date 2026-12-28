// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse.fetch

import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.RevoktSocketFactories
import java.io.IOException
import java.net.URI
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/**
 * One fetch over an `HttpsURLConnection` (spec §3 `HttpFetcher` and `FetchResponse`, §4 `http`): the part
 * `JdkHttpFetcher` and revokt-android's `AndroidHttpFetcher` share, so both keep the same guards. https only; the
 * platform's [socketFactory], read once per fetch before the connection opens and refused when revokt made it (a
 * revokt instance's `sslContext()` or revokt-okhttp's `.revokt(...)`: [RevoktSocketFactories], §10 "No
 * self-lockout"), behind [TlsOnlySocketFactory], which
 * refuses a plain socket and one with endpoint identification already set; the per-connection [hostnameVerifier]; no
 * redirect followed, no response cache; [FetchRequest.timeoutMillis] as the connect and read timeout, and as the
 * [FetchDeadline] of everything from the connect, a host name lookup apart, to the end of the body, after which the
 * connection is closed and the fetch throws `SocketTimeoutException`; the request's headers, then `Accept-Encoding:
 * gzip` and `Connection: close`; a body read under [FetchRequest.maxBodyBytes] after inflating, and any
 * `Content-Encoding` but gzip refused; an interrupt seen before connecting or between body reads throws
 * `InterruptedIOException`; the connection is always disconnected. [configure] adds the fetcher's own settings last,
 * before the connection opens.
 *
 * `@RevoktInternalApi`: revokt's own fetchers call it; it is no consumer surface.
 */
@RevoktInternalApi
public object HttpsUrlConnectionFetch {
    /** Fetches [request] as [fetcher], named in its errors (never the URL). */
    public fun fetch(
        request: FetchRequest,
        fetcher: String,
        socketFactory: () -> SSLSocketFactory,
        hostnameVerifier: HostnameVerifier,
        configure: (HttpsURLConnection) -> Unit,
    ): FetchResponse {
        val url = URI(request.url)
        // https only: an http URL would open a plain HttpURLConnection.
        val https = url.scheme.equals("https", ignoreCase = true)
        if (!https) throw IOException("$fetcher fetches https only, got ${url.scheme}")
        val factory = notRevokts(fetcher, socketFactory())
        throwIfInterrupted()
        val connection = url.toURL().openConnection() as HttpsURLConnection
        val timeout = request.timeoutMillis.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
        return FetchDeadline(timeout.toLong(), connection::disconnect).use { deadline ->
            connection.sslSocketFactory = TlsOnlySocketFactory(factory, deadline)
            deadline.bound { exchange(connection, request, hostnameVerifier, timeout, configure) }
        }
    }

    /** Sends [request] on [connection] and reads the answer, then disconnects. */
    private fun exchange(
        connection: HttpsURLConnection,
        request: FetchRequest,
        hostnameVerifier: HostnameVerifier,
        timeout: Int,
        configure: (HttpsURLConnection) -> Unit,
    ): FetchResponse {
        try {
            connection.hostnameVerifier = hostnameVerifier
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = timeout
            connection.readTimeout = timeout
            for ((name, value) in request.headers) connection.setRequestProperty(name, value)
            connection.setRequestProperty("Accept-Encoding", "gzip")
            // A server that honours it (RFC 9112 §9.6) closes the connection after this response, and the client, which
            // reads keep-alive from the response, then never pools or drains it. "close" is the one value of this
            // restricted header that the JDK's HttpURLConnection sends.
            connection.setRequestProperty("Connection", "close")
            configure(connection)
            val status = connection.responseCode
            // -1: the response was not valid HTTP.
            if (status < HTTP_CONTINUE) throw IOException("no valid HTTP status from ${request.url}")
            throwIfInterrupted()
            // getInputStream throws for a 4xx or 5xx; the error stream is null when there is no body.
            val stream = if (status >= HTTP_BAD_REQUEST) connection.errorStream else connection.inputStream
            val (body, headers) = decodedBody(stream, connection.headerFields, request.maxBodyBytes)
            return FetchResponse.of(status, headers, body)
        } finally {
            // Always drops the socket: no connection outlives its fetch (a body over the cap is never drained, and the
            // keep-alive cache matches a pooled connection by socket factory identity, which is per fetch here).
            connection.disconnect()
        }
    }
}

/**
 * [factory], or `IOException` when revokt made it, a revokt instance's `sslContext()` or revokt-okhttp's `.revokt(...)`
 * (§10 "No self-lockout"): the fetcher's `build()` check runs once, and the default factory can be replaced after it,
 * or the fetcher wrapped in another.
 */
private fun notRevokts(
    fetcher: String,
    factory: SSLSocketFactory,
): SSLSocketFactory {
    if (RevoktSocketFactories.isRevokts(factory)) throw IOException("$fetcher's socket factory is wired with revokt")
    return factory
}

private const val HTTP_CONTINUE = 100
private const val HTTP_BAD_REQUEST = 400
