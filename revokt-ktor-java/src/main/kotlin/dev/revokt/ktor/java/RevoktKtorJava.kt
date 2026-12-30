// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:JvmName("RevoktKtorJava")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.ktor.java

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.Revokt
import dev.revokt.ktor.RevoktKtorWiring
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.java.JavaHttpConfig
import javax.net.ssl.X509TrustManager

/**
 * Wires revokt into this Ktor client's Java engine (spec §5.4 in ktor.md): the engine's `java.net.http` client takes
 * `revokt.sslContext(delegate)` as its `SSLContext`, whose only trust manager is `revokt.trustManager(delegate)`.
 *
 * ```kotlin
 * val client = HttpClient(Java) { revokt(revokt) }
 * ```
 *
 * - **It does not start revokt.** Before `revokt.start()` and after `revokt.close()`, revokt does not evaluate a
 *   handshake that passes the platform's checks, and nothing fails to show it: `revokt.counters().unevaluated` counts it.
 * - **The delegate.** A null [delegate] is `revokt.trustManager`, the single instance over the platform's default
 *   delegate, so every client wired without one counts once toward `maxTrustManagers`; an explicit one is
 *   `revokt.trustManager(delegate)`, a further instance (spec §4). A delegate `trustManager(delegate)` refuses throws
 *   here, as it does there, and the config is left unchanged.
 * - **Call it last.** It adds an `engine { }` block whose `config { }` sets the `SSLContext`: it replaces one an
 *   earlier block set, and a later block's `sslContext(...)` replaces revokt's.
 * - **No wait for data.** The engine handshakes on an `SSLEngine`, whose `checkServerTrusted` overload never waits for
 *   the first data (spec §5.1 overload table): until it is installed, a handshake allows what `NO_DATA` would reject.
 * - **The `SSLContext`.** The client holds the context for as long as it lives, so `revokt.sslContext(delegate)`
 *   returns that same context, and its TLS session cache, to every client wired over the delegate meanwhile (spec
 *   trust-managers.md: the memo holds each context weakly).
 * - **Not a fetcher's client.** The engine configuration is marked, so `KtorHttpFetcher` over this client, or over any
 *   client on its engine, fails `Revokt.Builder.build()` (spec §4's self-lockout R), even after a later block replaces
 *   the TLS.
 */
public fun HttpClientConfig<JavaHttpConfig>.revokt(
    revokt: Revokt,
    delegate: X509TrustManager? = null,
) {
    // Before the engine block: a delegate the registry refuses throws here, with the config unchanged. The block holds
    // the context, and the engine's client holds it once built, so the memo keeps it for the client's lifetime.
    val context = revokt.sslContext(delegate)
    engine {
        RevoktKtorWiring.markWired(this)
        config { sslContext(context) }
    }
}
