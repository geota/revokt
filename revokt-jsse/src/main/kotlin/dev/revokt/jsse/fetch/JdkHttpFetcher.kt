// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The public FQN is dev.revokt.jsse.JdkHttpFetcher (detekt.yml), and the file sits under fetch/ so that the
// protected path **/fetch/** covers it (CONTRIBUTING §5).
@file:Suppress("InvalidPackageDeclaration")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.fetch.HttpsUrlConnectionFetch
import dev.revokt.jsse.fetch.JdkOnly
import dev.revokt.jsse.fetch.ProxyOnlyAuthenticator
import dev.revokt.jsse.fetch.RefusingHostnameVerifier
import java.io.IOException
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/**
 * The default [HttpFetcher] on the JVM (spec §3 module table, §4 `http`): one `HttpsURLConnection` per fetch, over the
 * platform's default TLS, never used on Android.
 *
 * - **TLS:** every handshake uses `HttpsURLConnection.getDefaultSSLSocketFactory()`, read at each fetch, and so the
 *   platform's trust manager; revokt adds no trust policy (§3 `HttpFetcher`, §5.1 "Fetches run no revokt trust
 *   manager"). `HttpsURLConnection` matches the host against the peer certificate after every handshake, resumed ones
 *   included, with a per-connection verifier that refuses any mismatch, so neither a consumer's global
 *   `HttpsURLConnection.setDefaultHostnameVerifier` nor a session another connection cached can turn the check off. A
 *   default factory whose sockets come with an endpoint identification algorithm already set would bypass that check,
 *   so the fetch refuses them. The match is the JDK's two-argument `HostnameChecker` (RFC 2818), which lacks the trust
 *   manager's public-suffix wildcard rule.
 * - **No self-lockout** (§4 `http` R, §10, trust-managers.md): `build()` throws `IllegalArgumentException` when that
 *   default factory is one revokt made (a revokt instance's `sslContext()` handed it out, or it is revokt-okhttp's
 *   `.revokt(...)` factory): set with `HttpsURLConnection.setDefaultSSLSocketFactory`, or the default after
 *   `SSLContext.setDefault(revokt.sslContext())` when nothing had read it before (`HttpsURLConnection` keeps the first
 *   default factory it reads, for the whole JVM, so this `build()` check pins that default: a later
 *   `SSLContext.setDefault` no longer reaches `HttpsURLConnection`).
 *   The feed would wait on the data it produces, and a revocation of the feed host would stop its own fetches. A fetch
 *   over such a factory throws `IOException` too, for a default replaced after `build()` or a fetcher wrapped in
 *   another. Residual: a consumer's factory that wraps revokt's, one from a consumer's own `SSLContext` over
 *   `revokt.trustManager`, or one another copy of revokt-jsse (another class loader) made cannot be told from the
 *   platform's.
 * - **Proxy:** `ProxySelector.getDefault()`; revokt configures none. A per-connection authenticator answers
 *   `RequestorType.PROXY` from `Authenticator.getDefault()` and never answers a server, so a 401 never reaches the
 *   JVM's default credentials. Basic auth to an HTTPS tunnel stays disabled by the JDK unless
 *   `jdk.http.auth.tunneling.disabledSchemes` is cleared; proxy-authenticated fleets use the OkHttp fetcher.
 * - **Responses:** a 3xx, 401 or 407 is returned unfollowed and unanswered, with its status (the engine's `FAILED`).
 *   No response cache is consulted. The fetcher sends `Accept-Encoding: gzip`, whatever the request's headers say, and
 *   inflates a gzip body; a body longer than [FetchRequest.maxBodyBytes], after inflating, throws before more than
 *   that is buffered. Any other `Content-Encoding` throws.
 * - **Time and interruption:** [FetchRequest.timeoutMillis] is the connect and the read timeout, and the deadline of the
 *   whole fetch: a daemon thread, one per fetch and gone with it, then closes the connection, so a peer that keeps
 *   sending, in a proxy's `CONNECT`, the handshake, the headers or the body, cannot hold the fetch, which throws
 *   `SocketTimeoutException`. An interrupt seen before connecting or between body reads disconnects and throws
 *   `InterruptedIOException`, the interrupt flag left set; a read blocked in the socket ends at the deadline. A host name
 *   lookup is the resolver's to bound: nothing can cut it short.
 *
 * Residuals the JDK gives no per-connection switch for: a default `CookieHandler` sees these requests, and the JDK's
 * transparent Negotiate or NTLM can answer a 401 from OS or JAAS credentials without asking any authenticator.
 */
public class JdkHttpFetcher private constructor(
    private val socketFactory: () -> SSLSocketFactory,
) : CheckedHttpFetcher {
    /** A fetcher over the platform's default TLS. */
    public constructor() : this(HttpsURLConnection::getDefaultSSLSocketFactory)

    /** Spec §4 `http` R: the default socket factory is not revokt's (§10 "No self-lockout"). */
    @RevoktInternalApi
    override fun requireBuildable() {
        require(!RevoktSocketFactories.isRevokts(socketFactory())) {
            "http: JdkHttpFetcher's socket factory (HttpsURLConnection.getDefaultSSLSocketFactory()) is wired with " +
                "revokt (revokt made it: a revokt instance's sslContext() or revokt-okhttp's .revokt(...)); revokt's " +
                "own fetches must not run behind a revokt trust manager (spec §4, §10 \"No self-lockout\")"
        }
    }

    @Throws(IOException::class)
    override fun fetch(request: FetchRequest): FetchResponse =
        HttpsUrlConnectionFetch.fetch(
            request,
            "JdkHttpFetcher",
            socketFactory,
            hostnameVerifier = RefusingHostnameVerifier,
            configure = ::proxyOnly,
        )

    /** Answers a proxy's challenge from the JVM's default authenticator and never a server's. */
    @JdkOnly
    private fun proxyOnly(connection: HttpsURLConnection) {
        connection.setAuthenticator(ProxyOnlyAuthenticator)
    }

    internal companion object {
        /** A fetcher over [socketFactory]. The constructor is private because Java can call an `internal` one. */
        @JvmSynthetic
        internal fun over(socketFactory: () -> SSLSocketFactory): JdkHttpFetcher = JdkHttpFetcher(socketFactory)
    }
}
