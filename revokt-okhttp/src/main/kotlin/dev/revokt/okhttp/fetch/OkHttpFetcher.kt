// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The public FQN is dev.revokt.okhttp.OkHttpFetcher (detekt.yml), and the file sits under fetch/ so that the protected
// path **/fetch/** covers it (CONTRIBUTING §5), as JdkHttpFetcher does.
@file:Suppress("InvalidPackageDeclaration")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.okhttp

import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.CheckedHttpFetcher
import dev.revokt.jsse.RevoktSocketFactories
import dev.revokt.jsse.RevoktTrustManager
import dev.revokt.okhttp.fetch.ChallengeRefused
import dev.revokt.okhttp.fetch.RecheckHost
import dev.revokt.okhttp.fetch.RefuseChallenges
import dev.revokt.okhttp.fetch.RefusedTunnelAsStatus
import dev.revokt.okhttp.fetch.decoded
import dev.revokt.okhttp.fetch.throwIfInterrupted
import okhttp3.Authenticator
import okhttp3.CookieJar
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.internal.tls.OkHostnameVerifier
import java.io.IOException
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocketFactory

/**
 * An [dev.revokt.HttpFetcher] over a consumer's [OkHttpClient] (spec §3 module table, §4 `http`), OkHttp 4.12 or 5.x:
 * the preferred default on Android, and the fetcher for proxy-authenticated fleets on the JVM.
 *
 * - **TLS:** the base client's, kept: its `sslSocketFactory` and trust manager, and its `hostnameVerifier`, which must
 *   be OkHttp's default, or the one `.revokt(...)` sets, which makes the same check (`Revokt.Builder.build()` throws
 *   `IllegalArgumentException` otherwise: a replaced verifier can accept a host the certificate does not name). A fetch
 *   over such a client throws too, for a fetcher that reached `build()` wrapped in another one, and a network
 *   interceptor matches the host against the leaf certificate with OkHttp's default verifier before each request is
 *   written, whatever verifier the call ended up with. revokt adds no trust policy (§3 `HttpFetcher`).
 * - **No self-lockout** (§4 `http` R, §10, trust-managers.md): `build()` throws `IllegalArgumentException` for a
 *   base client wired with revokt, one whose `x509TrustManager` is a `RevoktTrustManager` or whose `sslSocketFactory`
 *   revokt made (`.revokt(...)`'s, or one a revokt instance's `sslContext()` handed out), whatever trust manager it is
 *   paired with: the feed would wait on the data it produces, and a revocation of the feed host would stop its own
 *   fetches. A fetch over such a client throws `IOException` too, for a fetcher that reached `build()` wrapped in
 *   another one. Residual: a socket factory or trust manager revokt did not make, whose context or delegate chain
 *   holds a `RevoktTrustManager` (a consumer `SSLContext` over `revokt.trustManager`, or a wrapper around a revokt
 *   factory), paired with a plain trust manager, cannot be told from the platform's.
 * - **Forced:** `followRedirects(false)` and `followSslRedirects(false)`, so a 3xx is returned unfollowed (§7.1);
 *   `authenticator(NONE)`, `cookieJar(NO_COOKIES)` and `cache(null)`, so no consumer disk cache serves a request that
 *   carries no `If-None-Match` (a fresh install, after `resetStoredData()`) from its own `max-age`.
 * - **Inherited, consumer-owned:** proxy, proxy selector and proxy authenticator, dns, connection pool and dispatcher,
 *   `certificatePinner`, and the application and network interceptors, which see every revokt request: the consumer
 *   must not attach credential-adding interceptors to the base client.
 * - **Responses:** https only. A 401 or 407 is returned with its status and headers and no body, never answered: the
 *   last network interceptor stops it before OkHttp's follow-up step, and a proxy's 407 to the `CONNECT` that the base
 *   client's proxy authenticator does not answer is returned the same way. The request goes without the engine's
 *   `Accept-Encoding`, so OkHttp asks for gzip and inflates the body; it is read under [FetchRequest.maxBodyBytes],
 *   after inflating, and a longer body throws before more than that (and one okio segment) is buffered. A body still
 *   marked gzip is inflated under the cap too; any other `Content-Encoding` throws.
 * - **Time and interruption:** [FetchRequest.timeoutMillis] is the call timeout, which ends the whole call, the body
 *   read included; the engine's `Future.get` stays the bound. An interrupt seen before the call or between body reads
 *   throws `InterruptedIOException`, the interrupt flag left set; okio checks it before each socket read too.
 *
 * On OkHttp 5 an application interceptor can replace the call's settings (`Interceptor.Chain.withCache`,
 * `withCookieJar`, `withSslSocketFactory` and the like): apart from the hostname recheck and the unanswered 401 and
 * 407, which run after any such override, those are the consumer's, as above. That includes a per-call
 * `withSslSocketFactory` over a revokt trust manager, which `build()` cannot see.
 */
public class OkHttpFetcher(
    baseClient: OkHttpClient,
) : CheckedHttpFetcher {
    // .revokt(...)'s verifier makes the same check; a client whose TLS was replaced after it still has it.
    private val defaultVerifier =
        baseClient.hostnameVerifier === OkHostnameVerifier || baseClient.hostnameVerifier === PerHostVerifier
    private val behindRevokt =
        baseClient.x509TrustManager is RevoktTrustManager ||
            tlsFactory(baseClient)?.let(RevoktSocketFactories::isRevokts) == true

    private val client: OkHttpClient =
        baseClient
            .newBuilder()
            .followRedirects(false)
            .followSslRedirects(false)
            .authenticator(Authenticator.NONE)
            .proxyAuthenticator(RefusedTunnelAsStatus(baseClient.proxyAuthenticator))
            .cookieJar(CookieJar.NO_COOKIES)
            .cache(null)
            .addNetworkInterceptor(RecheckHost)
            .addNetworkInterceptor(RefuseChallenges)
            .build()

    /**
     * Spec §4 `http` R: the base client's `hostnameVerifier` is OkHttp's default, and its trust manager is not revokt's
     * (§10 "No self-lockout").
     */
    @RevoktInternalApi
    override fun requireBuildable() {
        require(defaultVerifier) {
            "http: OkHttpFetcher's base client replaces OkHttp's default hostnameVerifier; the fetcher keeps " +
                "the base client's verifier, so it must be the default (spec §4)"
        }
        require(!behindRevokt) {
            "http: OkHttpFetcher's base client is wired with revokt (its x509TrustManager is a RevoktTrustManager, " +
                "or its sslSocketFactory is revokt's); revokt's own fetches must not run behind a revokt trust " +
                "manager (spec §4, §10 \"No self-lockout\")"
        }
    }

    @Throws(IOException::class)
    override fun fetch(request: FetchRequest): FetchResponse {
        // build() refuses this fetcher, but one wrapped in another HttpFetcher reaches build() unchecked.
        if (!defaultVerifier) {
            throw IOException(
                "OkHttpFetcher's base client replaces OkHttp's default hostnameVerifier",
            )
        }
        // The same for a base client wired with revokt (§10 "No self-lockout").
        if (behindRevokt) throw IOException("OkHttpFetcher's base client is wired with revokt")
        // The URL is never named in a message: it may carry credentials.
        val url = request.url.toHttpUrlOrNull() ?: throw IOException("OkHttpFetcher fetches https URLs only")
        if (!url.isHttps) throw IOException("OkHttpFetcher fetches https only, got ${url.scheme}")
        val builder = Request.Builder().url(url)
        for ((name, value) in request.headers) {
            // OkHttp asks for gzip, and inflates, only when the request names no encoding itself.
            if (!name.equals("Accept-Encoding", ignoreCase = true)) builder.header(name, value)
        }
        val call = client.newCall(builder.build())
        call.timeout().timeout(request.timeoutMillis.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
        throwIfInterrupted()
        val response =
            try {
                call.execute()
            } catch (refused: ChallengeRefused) {
                return refused.toFetchResponse()
            }
        return response.use { decoded(it, request.maxBodyBytes) }
    }
}

/** [client]'s socket factory, or null for a cleartext-only client, whose getter throws. */
private fun tlsFactory(client: OkHttpClient): SSLSocketFactory? =
    try {
        client.sslSocketFactory
    } catch (
        @Suppress("SwallowedException") e: IllegalStateException,
    ) {
        null
    }
