// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:JvmName("RevoktKtorOkHttp")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.ktor.okhttp

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.Revokt
import dev.revokt.ktor.RevoktKtorWiring
import dev.revokt.okhttp.okHttpWiring
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.okhttp.OkHttpConfig
import javax.net.ssl.X509TrustManager

/**
 * Wires revokt into this Ktor client's OkHttp engine (spec §5.4 in ktor.md): every `OkHttpClient` the engine builds is
 * wired with revokt-okhttp's `OkHttpClient.Builder.revokt(revokt, delegate)` (spec §4), so its TLS is
 * `revokt.sslContext(delegate)` and its `x509TrustManager` is `revokt.trustManager(delegate)`. On the JVM OkHttp's
 * `CertificatePinner` and `Handshake.peerCertificates` then clean the chain over the trust manager that verified it.
 *
 * ```kotlin
 * val client = HttpClient(OkHttp) { revokt(revokt) }
 * ```
 *
 * - **It does not start revokt.** Before `revokt.start()` and after `revokt.close()`, revokt does not evaluate a
 *   handshake that passes the platform's checks, and nothing fails to show it: `revokt.counters().unevaluated` counts it.
 * - **The delegate.** A null [delegate] is `revokt.trustManager`, the single instance over the platform's default
 *   delegate, so every client wired without one counts once toward `maxTrustManagers`; an explicit one is
 *   `revokt.trustManager(delegate)`, a further instance (spec §4). A delegate `trustManager(delegate)` refuses throws
 *   here, as it does there, and the config is left unchanged.
 * - **Call it last.** It adds an `engine { }` block whose `config { }` sets the client builder's socket factory and
 *   trust manager after the `preconfigured` client's and an earlier block's: it replaces their TLS, and a later block's
 *   `sslSocketFactory(...)` replaces revokt's.
 * - **Waits for data.** The engine handshakes on a socket, whose `checkServerTrusted` overload waits at flow step 0 for
 *   the first data under a policy that needs it (spec §5.1 overload table, "Readiness").
 * - **A handshake for every host.** The engine's client does not send a request for one host over another host's HTTP/2
 *   connection, as OkHttp's default `hostnameVerifier` would let it (spec §5.1 "Shared connections"). A later block that
 *   sets that default again turns this off, as revokt-okhttp's `revokt(...)` says; so does an application interceptor
 *   that sets it with OkHttp 5's `Chain.withHostnameVerifier`, for its calls.
 * - **The `SSLContext`.** The client has one of its own, so it shares TLS sessions with no other client (spec
 *   trust-managers.md "A session another client accepted").
 * - **Not a fetcher's client.** The engine configuration is marked, so `KtorHttpFetcher` over this client, or over any
 *   client on its engine, fails `Revokt.Builder.build()` (spec §4's self-lockout R), even after a later block replaces
 *   the TLS.
 */
public fun HttpClientConfig<OkHttpConfig>.revokt(
    revokt: Revokt,
    delegate: X509TrustManager? = null,
) {
    // Before the engine block: a delegate the registry refuses throws here, with the config unchanged. The engine builds
    // an OkHttpClient for each timeout its requests set, and runs the block for each: one wiring gives them one context.
    val wire = okHttpWiring(revokt, delegate)
    engine {
        RevoktKtorWiring.markWired(this)
        config {
            wire(this)
        }
    }
}
