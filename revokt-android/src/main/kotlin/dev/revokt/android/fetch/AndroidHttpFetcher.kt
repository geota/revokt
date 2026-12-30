// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The public FQN is dev.revokt.android.AndroidHttpFetcher, which revokt-jsse looks up by name, and the file sits under
// fetch/ so that the protected path **/fetch/** covers it (CONTRIBUTING §5), as JdkHttpFetcher does.
@file:Suppress("InvalidPackageDeclaration")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.RevoktInternalApi
import dev.revokt.android.fetch.HostVerifier
import dev.revokt.jsse.fetch.HttpsUrlConnectionFetch
import java.io.IOException
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/**
 * The default [HttpFetcher] on Android without revokt-okhttp (spec §3 module table, §4 `http`, `android.md` "The
 * fetcher"): one `HttpsURLConnection` per fetch over the platform's default TLS, with `JdkHttpFetcher`'s guards and
 * without its per-connection authenticator, which Android's libcore does not have.
 *
 * - **TLS:** every handshake uses `HttpsURLConnection.getDefaultSSLSocketFactory()`, read at each fetch, and so the
 *   platform's trust manager; revokt adds no trust policy. A socket that is not an `SSLSocket`, or that comes with an
 *   endpoint identification algorithm already set, fails the fetch, as on the JDK, and so does a factory revokt made
 *   (a revokt instance's `sslContext()`, or revokt-okhttp's `.revokt(...)`; §10 "No self-lockout"), before any request.
 * - **Host:** a per-connection verifier, OkHttp's `OkHostnameVerifier` ported, which Android's `HttpsURLConnection` asks
 *   on every new connection, resumed ones included; a consumer's `HttpsURLConnection.setDefaultHostnameVerifier` never
 *   applies. Subject alternative names only.
 * - **Responses:** a 3xx is returned unfollowed, with its status. No response cache is consulted. `Accept-Encoding:
 *   gzip` is sent whatever the request says, and a gzip body is inflated under [FetchRequest.maxBodyBytes]; any other
 *   `Content-Encoding` throws. `Connection: close` is sent and the connection disconnected after each fetch.
 * - **Time and interruption:** [FetchRequest.timeoutMillis] is the connect and the read timeout, and the deadline of the
 *   whole fetch, at which its connection is closed and it throws `SocketTimeoutException`; a host name lookup is
 *   the resolver's to bound. An interrupt seen before connecting or between body reads disconnects and throws
 *   `InterruptedIOException`.
 *
 * Residuals (§10 residual 12, `android.md`): Android's `HttpsURLConnection` answers a Basic challenge, a server's 401
 * or a proxy's 407, from the VM-global `Authenticator.getDefault()`, with no per-connection switch, so an app that sets
 * one can have its credentials sent once to a trusted intercepting proxy; with none set, a 401 is returned with its
 * status (the engine's `FAILED`), and a 407 throws, `FAILED` with no status. The OkHttp fetcher has neither residual.
 */
public class AndroidHttpFetcher private constructor(
    private val socketFactory: () -> SSLSocketFactory,
) : HttpFetcher {
    /** A fetcher over the platform's default TLS. */
    public constructor() : this(HttpsURLConnection::getDefaultSSLSocketFactory)

    @Throws(IOException::class)
    override fun fetch(request: FetchRequest): FetchResponse =
        HttpsUrlConnectionFetch.fetch(
            request,
            "AndroidHttpFetcher",
            socketFactory,
            hostnameVerifier = HostVerifier,
        ) {}

    override fun toString(): String = "AndroidHttpFetcher"

    internal companion object {
        /** A fetcher over [socketFactory]. The constructor is private because Java can call an `internal` one. */
        @JvmSynthetic
        internal fun over(socketFactory: () -> SSLSocketFactory): AndroidHttpFetcher = AndroidHttpFetcher(socketFactory)
    }
}
