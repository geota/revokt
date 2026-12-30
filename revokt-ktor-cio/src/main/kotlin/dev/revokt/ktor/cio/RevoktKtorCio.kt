// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:JvmName("RevoktKtorCio")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.ktor.cio

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.Revokt
import dev.revokt.ktor.RevoktKtorWiring
import dev.revokt.ktor.fetch.isAndroidRuntime
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.cio.CIOEngineConfig
import javax.net.ssl.X509TrustManager

/**
 * Wires revokt into this Ktor client's CIO engine (spec §5.4 in ktor.md): the engine's TLS, ktor-network-tls, takes
 * `revokt.trustManager(delegate)` as its `https { trustManager }`. CIO's TLS has no `SSLContext`, so none is involved.
 *
 * ```kotlin
 * val client = HttpClient(CIO) { revokt(revokt) }
 * ```
 *
 * - **Not on Android.** On an Android runtime (detected as spec §4's R `PLATFORM_TRUST_MISMATCH` detects one) it
 *   throws `IllegalStateException` before it changes the config: CIO calls the 2-arg `checkServerTrusted`, which
 *   Android's `RootTrustManager` throws on with any network security config `<domain-config>` (spec §5.2). Use the
 *   OkHttp or Android engine there.
 * - **It does not start revokt.** Before `revokt.start()` and after `revokt.close()`, revokt does not evaluate a
 *   handshake that passes the platform's checks, and nothing fails to show it: `revokt.counters().unevaluated` counts it.
 * - **The delegate.** A null [delegate] is `revokt.trustManager`, the single instance over the platform's default
 *   delegate, so every client wired without one counts once toward `maxTrustManagers`; an explicit one is
 *   `revokt.trustManager(delegate)`, a further instance (spec §4). A delegate `trustManager(delegate)` refuses throws
 *   here, as it does there, and the config is left unchanged.
 * - **Call it last.** It adds an `engine { }` block whose `https { }` sets the trust manager: it replaces one an earlier
 *   block set, and a later block's `https { trustManager = ... }` replaces revokt's.
 * - **No wait for data.** CIO calls the 2-arg `checkServerTrusted`, which never waits for the first data (spec §5.1
 *   overload table): until it is installed, a handshake allows what `NO_DATA` would reject.
 * - **Not a fetcher's client.** The engine configuration is marked, so `KtorHttpFetcher` over this client, or over any
 *   client on its engine, fails `Revokt.Builder.build()` (spec §4's self-lockout R), even after a later block replaces
 *   the trust manager.
 */
public fun HttpClientConfig<CIOEngineConfig>.revokt(
    revokt: Revokt,
    delegate: X509TrustManager? = null,
): Unit = wireRevokt(revokt, delegate, ::isAndroidRuntime)

/** [revokt], with the Android runtime probe [isAndroid] injectable for the JVM tests. */
internal fun HttpClientConfig<CIOEngineConfig>.wireRevokt(
    revokt: Revokt,
    delegate: X509TrustManager?,
    isAndroid: () -> Boolean,
) {
    // Spec §5.4 "CIO on Android": refused at wiring, before the trust manager is resolved or any block is added.
    check(!isAndroid()) {
        "Ktor's CIO engine is refused on Android (CIO_ON_ANDROID): it calls the 2-arg " +
            "checkServerTrusted, which fails with any network security config domain-config; use the OkHttp or " +
            "Android engine (spec §5.4)"
    }
    // Before the engine block: a delegate the registry refuses throws here, with the config unchanged.
    val trustManager = if (delegate == null) revokt.trustManager else revokt.trustManager(delegate)
    engine {
        RevoktKtorWiring.markWired(this)
        https { this.trustManager = trustManager }
    }
}
