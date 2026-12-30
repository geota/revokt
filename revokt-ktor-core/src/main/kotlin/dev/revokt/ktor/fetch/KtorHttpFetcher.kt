// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The public FQN is dev.revokt.ktor.KtorHttpFetcher (detekt.yml), and the file sits under fetch/ so that the protected
// path **/fetch/** covers it (CONTRIBUTING §5), as JdkHttpFetcher and OkHttpFetcher do.
@file:Suppress("InvalidPackageDeclaration")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.ktor

import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.CheckedHttpFetcher
import dev.revokt.ktor.fetch.FetchInterrupted
import dev.revokt.ktor.fetch.describesEncodedBody
import dev.revokt.ktor.fetch.isAndroidRuntime
import dev.revokt.ktor.fetch.isGzip
import dev.revokt.ktor.fetch.readBody
import dev.revokt.ktor.fetch.throwIfInterrupted
import io.ktor.client.HttpClient
import io.ktor.client.request.headers
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.jvm.javaio.toInputStream
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.net.HttpURLConnection.HTTP_PROXY_AUTH
import java.net.HttpURLConnection.HTTP_UNAUTHORIZED
import java.net.SocketTimeoutException
import kotlin.coroutines.ContinuationInterceptor

/**
 * An [dev.revokt.HttpFetcher] over a consumer's Ktor [HttpClient] (spec §3 module table, §4 `http`, §5.4 in ktor.md),
 * on any engine but CIO on Android.
 *
 * - **Engine:** the client's engine, kept, with its TLS, hostname verification, proxy, connection pool and timeouts:
 *   revokt adds no trust policy (§3 `HttpFetcher`). The fetcher sends through a client of its own over that engine,
 *   so none of the consumer client's plugins (cookies, cache, auth, default request, retry, logging) sees a revokt
 *   request, and redirects are not followed (§7.1).
 * - **Refused** at `Revokt.Builder.build()` (`IllegalArgumentException`) and at each fetch (`IOException`, for a
 *   fetcher that reached `build()` wrapped in another): an engine wired to a revokt trust manager (§4's self-lockout
 *   R, §10 "No self-lockout"; [RevoktKtorWiring] says what is detected); an OkHttp engine whose `preconfigured` client
 *   replaces OkHttp's default hostname verifier (§4 `http` R, as `OkHttpFetcher` reads its base client); and on an
 *   Android runtime Ktor's CIO engine (R `CIO_ON_ANDROID`: CIO calls the 2-arg `checkServerTrusted`, which Android's
 *   `RootTrustManager` throws on with any `<domain-config>`).
 * - **Responses:** https only. A 3xx is returned unfollowed and a 401 or 407 unanswered, with its status and headers
 *   and no body. The fetcher sends `Accept-Encoding: gzip`, whatever the request's headers say, and inflates a gzip
 *   body; a body longer than [FetchRequest.maxBodyBytes], after inflating, throws before more than that is buffered,
 *   and any other `Content-Encoding` throws.
 * - **Time and interruption:** [FetchRequest.timeoutMillis] bounds the whole fetch, the body read included; the
 *   engine's `Future.get` stays the bound. An interrupt seen before the request or while it runs cancels it and throws
 *   `InterruptedIOException`, the interrupt flag left set. The body is read on the fetch's own thread, whichever
 *   dispatcher Ktor runs `HttpStatement.execute`'s block on.
 * - **Lifetime:** the fetcher does not own the engine: keep [client] open for the `Revokt`'s lifetime, since closing it
 *   closes the engine and fails every later fetch.
 *
 * What the engine's own configuration sets is the consumer's, since ktor-client-core cannot see into it, and applies
 * to revokt's requests too: OkHttp's and Java's `config { }` lambdas (a redirect policy, an authenticator, a cookie
 * store, a cache, a hostname verifier), Android's `requestConfig` (which runs after the engine turns redirects and
 * caches off) and `sslManager`, and the JVM's default `CookieHandler` and `Authenticator`, which Android's
 * `HttpURLConnection` reads.
 */
public class KtorHttpFetcher private constructor(
    client: HttpClient,
    private val isAndroid: () -> Boolean,
    private val bodyReader: (InputStream, Boolean, Long) -> ByteArray,
) : CheckedHttpFetcher {
    /** A fetcher over [client]'s engine; keep [client] open for the `Revokt`'s lifetime. */
    public constructor(client: HttpClient) : this(client, ::isAndroidRuntime, ::readBody)

    private val base = client

    // The consumer's engine under a client of the fetcher's own: no consumer plugin, no redirect, no transformers.
    private val own: HttpClient =
        HttpClient(client.engine) {
            followRedirects = false
            expectSuccess = false
            useDefaultTransformers = false
        }

    /** Spec §4 `http` R: the self-lockout rule, the preconfigured client's hostname verifier, then `CIO_ON_ANDROID`. */
    @RevoktInternalApi
    override fun requireBuildable() {
        refusal()?.let { throw IllegalArgumentException(it) }
    }

    @Throws(IOException::class)
    override fun fetch(request: FetchRequest): FetchResponse {
        // build() refuses these clients, but a fetcher wrapped in another HttpFetcher reaches build() unchecked.
        refusal()?.let { throw IOException(it) }
        // The URL is never named in a message: it may carry credentials.
        val url =
            try {
                Url(request.url)
            } catch (
                @Suppress("SwallowedException") e: IllegalArgumentException,
            ) {
                throw IOException("KtorHttpFetcher fetches https URLs only")
            }
        if (url.protocol != URLProtocol.HTTPS) {
            throw IOException("KtorHttpFetcher fetches https only, got ${url.protocol.name}")
        }
        throwIfInterrupted()
        val timeout = request.timeoutMillis.coerceAtLeast(1L)
        return try {
            runBlocking {
                // The fetch's own event loop: the body is read on this thread even when Ktor runs execute's block on
                // the engine's dispatcher (io.ktor.client.statement.useEngineDispatcher, the default from Ktor 4).
                val fetchThread = checkNotNull(coroutineContext[ContinuationInterceptor])
                withTimeout(timeout) {
                    own
                        .prepareGet(url) {
                            headers {
                                for ((name, value) in request.headers) {
                                    if (!name.equals(HttpHeaders.AcceptEncoding, ignoreCase = true)) append(name, value)
                                }
                                // The fetcher inflates gzip itself: Ktor's Java and CIO engines do not.
                                set(HttpHeaders.AcceptEncoding, "gzip")
                            }
                        }.execute { response ->
                            withContext(fetchThread) {
                                val body = response.bodyAsChannel()
                                decoded(response, body, request.maxBodyBytes, coroutineContext[Job], bodyReader)
                            }
                        }
                }
            }
        } catch (e: InterruptedException) {
            // runBlocking clears the flag when it sees an interrupt; the fetcher leaves it set.
            Thread.currentThread().interrupt()
            throw InterruptedIOException("fetch interrupted").apply { initCause(e) }
        } catch (e: FetchInterrupted) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: TimeoutCancellationException) {
            throw SocketTimeoutException("fetch timed out after $timeout ms").apply { initCause(e) }
        }
    }

    /** Why this fetcher's client is refused (spec §4 `http` R), or null. */
    private fun refusal(): String? =
        when {
            RevoktKtorWiring.isWired(base) -> {
                "http: KtorHttpFetcher's client is wired to a revokt trust manager; the revocation feed would " +
                    "wait on the data it fetches, and a revoked feed host would stop its own fetches (spec §4, §10 " +
                    "\"No self-lockout\")"
            }

            preconfiguredVerifierReplaced(base.engine.config) -> {
                "http: KtorHttpFetcher's client runs Ktor's OkHttp engine over a preconfigured OkHttpClient that " +
                    "replaces OkHttp's default hostnameVerifier; the engine keeps that verifier, so it must be the " +
                    "default (spec §4)"
            }

            base.engine.javaClass.name == CIO_ENGINE && isAndroid() -> {
                "CIO_ON_ANDROID: KtorHttpFetcher's client runs Ktor's CIO engine on Android, " +
                    "whose 2-arg checkServerTrusted fails with any network security config domain-config; use the " +
                    "OkHttp or Android engine (spec §4, §5.4)"
            }

            else -> {
                null
            }
        }

    internal companion object {
        /**
         * A fetcher with the runtime probe and the body reader given. The constructor is private because Java can call an
         * `internal` one.
         */
        @JvmSynthetic
        internal fun over(
            client: HttpClient,
            isAndroid: () -> Boolean,
            bodyReader: (InputStream, Boolean, Long) -> ByteArray,
        ): KtorHttpFetcher = KtorHttpFetcher(client, isAndroid, bodyReader)
    }
}

/**
 * [response] as a [FetchResponse]: its status and headers, and its [body] read under [maxBodyBytes] and inflated when
 * it is gzip. A 401 or 407 is returned without its body.
 */
private fun decoded(
    response: HttpResponse,
    body: ByteReadChannel,
    maxBodyBytes: Long,
    job: Job?,
    bodyReader: (InputStream, Boolean, Long) -> ByteArray,
): FetchResponse {
    val status = response.status.value
    val headers = response.headers.entries()
    val builder = FetchResponse.Builder().status(status)
    if (status == HTTP_UNAUTHORIZED || status == HTTP_PROXY_AUTH) {
        for ((name, values) in headers) for (value in values) builder.addHeader(name, value)
        return builder.build()
    }
    val gzip = isGzip(headers)
    for ((name, values) in headers) {
        if (gzip && describesEncodedBody(name)) continue
        for (value in values) builder.addHeader(name, value)
    }
    // A blocking stream over the body channel, read on the fetch's thread (the caller runs this on its event loop);
    // cancelling [job], the fetch's timeout scope, ends its reads.
    val raw = body.toInputStream(job)
    return builder.body(bodyReader(raw, gzip, maxBodyBytes)).build()
}

private const val CIO_ENGINE = "io.ktor.client.engine.cio.CIOEngine"
