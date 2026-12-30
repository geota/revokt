// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:JvmName("RevoktKtorAndroid")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.ktor.android

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.Revokt
import dev.revokt.ktor.RevoktKtorWiring
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.android.AndroidEngineConfig
import java.lang.ref.Reference
import javax.net.ssl.X509TrustManager

/**
 * Wires revokt into this Ktor client's Android engine (spec §5.4 in ktor.md): through the engine's `sslManager`, each
 * `HttpsURLConnection` takes a socket factory of `revokt.sslContext(delegate)`, whose only trust manager is
 * `revokt.trustManager(delegate)`. The connection's hostname verifier is left as it is.
 *
 * ```kotlin
 * val client = HttpClient(Android) { revokt(revokt) }
 * ```
 *
 * - **It does not start revokt.** Before `revokt.start()` and after `revokt.close()`, revokt does not evaluate a
 *   handshake that passes the platform's checks, and nothing fails to show it: `revokt.counters().unevaluated` counts it.
 * - **The delegate.** A null [delegate] is `revokt.trustManager`, the single instance over the platform's default
 *   delegate, so every client wired without one counts once toward `maxTrustManagers`; an explicit one is
 *   `revokt.trustManager(delegate)`, a further instance (spec §4). A delegate `trustManager(delegate)` refuses throws
 *   here, as it does there, and the config is left unchanged.
 * - **Call it last.** It adds an `engine { }` block that sets `sslManager`: it replaces one an earlier block set, and a
 *   later block's `sslManager` replaces revokt's. The engine runs `requestConfig` after `sslManager` on every
 *   connection, so a `requestConfig` that sets the socket factory or hostname verifier replaces revokt's TLS whatever
 *   the block order; the mark still makes `KtorHttpFetcher` refuse such a client.
 * - **Waits for data.** The engine handshakes on a socket, whose `checkServerTrusted` overload waits at flow step 0 for
 *   the first data under a policy that needs it (spec §5.1 overload table, "Readiness").
 * - **The `SSLContext`.** The client holds the context for as long as it lives, so `revokt.sslContext(delegate)`
 *   returns that same context, and its TLS session cache, to every client wired over the delegate meanwhile (spec
 *   trust-managers.md: the memo holds each context weakly). Every connection takes the same socket factory, so
 *   `HttpURLConnection`'s pool, which keys on it, reuses the client's connections.
 * - **Not a fetcher's client.** The engine configuration is marked, so `KtorHttpFetcher` over this client, or over any
 *   client on its engine, fails `Revokt.Builder.build()` (spec §4's self-lockout R), even after a later block replaces
 *   the TLS.
 */
public fun HttpClientConfig<AndroidEngineConfig>.revokt(
    revokt: Revokt,
    delegate: X509TrustManager? = null,
) {
    // Before the engine block: a delegate the registry refuses throws here, with the config unchanged. The engine
    // configuration holds sslManager, and so the context, for the client's lifetime.
    val context = revokt.sslContext(delegate)
    val factory = context.socketFactory
    engine {
        RevoktKtorWiring.markWired(this)
        sslManager = { connection ->
            connection.sslSocketFactory = factory
            // The factory alone does not hold the SSLContext object the memo keys on.
            Reference.reachabilityFence(context)
        }
    }
}
