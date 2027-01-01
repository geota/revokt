// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// Spec §4: the binding extensions are top-level under @file:JvmName("RevoktOkHttp"); the builder form is
// RevoktOkHttp.install(builder, revokt, delegate?) from Java (spec §3 module table).
@file:JvmName("RevoktOkHttp")

package dev.revokt.okhttp

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.Revokt
import dev.revokt.jsse.RevoktTrustManager
import okhttp3.OkHttpClient
import okhttp3.internal.tls.OkHostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * Wires revokt into this builder (spec §4): its TLS becomes `revokt.sslContext(delegate)`, whose only trust manager is
 * `revokt.trustManager(delegate)`, and that trust manager is the client's `x509TrustManager`. On the JVM, OkHttp's
 * `CertificatePinner` and `Handshake.peerCertificates` then clean the chain over the same trust manager that verified
 * it (`BasicCertificateChainCleaner` over its accepted issuers). On Android OkHttp's cleaner calls the trust manager's
 * 3-arg `checkServerTrusted`, which returns the path the platform verified or, over a plain delegate, the path OkHttp
 * 5's own cleaner would build, whichever OkHttp the client uses (spec android.md). On both, a pin matches a certificate
 * on that path only, never an extra presented one. Java:
 * `RevoktOkHttp.install(builder, revokt)` and `RevoktOkHttp.install(builder, revokt, delegate)`.
 *
 * - **It does not start revokt.** Before `revokt.start()` and after `revokt.close()`, revokt does not evaluate a
 *   handshake that passes the platform's checks, and nothing fails to show it: `revokt.counters().unevaluated` counts it.
 * - **The delegate.** A null [delegate] is `revokt.trustManager`, the single instance over the platform's default
 *   delegate, so every client wired without one shares that instance and counts once toward `maxTrustManagers`; only
 *   distinct explicit delegates create further instances. A delegate `revokt.trustManager(delegate)` refuses throws
 *   as it does there.
 * - **Call it last.** A later `sslSocketFactory(...)` on this builder (a debug-proxy or pinning module) silently
 *   replaces revokt, and [revoktTrustManager] then answers null; [withRevokt] is the terminal form.
 * - **The `SSLContext`.** The client has one of its own, so it shares TLS sessions with no other client (spec
 *   trust-managers.md "A session another client accepted").
 * - **Key managers.** The context has none: a client certificate set by an earlier `sslSocketFactory(...)` is
 *   replaced too.
 * - **Connection pools.** Each call wires a socket factory of its own, and OkHttp pools connections per socket factory,
 *   so clients wired by separate calls share neither a pooled connection nor a TLS session. Wire once, then derive clients with `newBuilder()`.
 * - **A handshake for every host.** By itself OkHttp can send a request for a second host over the HTTP/2 connection of
 *   a first one, when both have the same address and the certificate names both; revokt would not be asked about the
 *   second. So where the builder has OkHttp's default `hostnameVerifier`, this sets one that makes the same check and
 *   that OkHttp does not share connections with (spec §5.1 "Shared connections"). It costs a further connection for each
 *   such host. A verifier of the app's own stays, and has the same effect. To share connections again, call
 *   `hostnameVerifier(OkHttpClient().hostnameVerifier)` after this. The second host then gets the first one's verdict,
 *   whatever a condition, an exemption or Android's `<domain-config>` says about it. On OkHttp 5 an application
 *   interceptor that sets that default with `Chain.withHostnameVerifier` does the same for its calls. The host is the
 *   URL's, not that of a `Host` header the app sets.
 */
@JvmName("install")
@JvmOverloads
public fun OkHttpClient.Builder.revokt(
    revokt: Revokt,
    delegate: X509TrustManager? = null,
): OkHttpClient.Builder {
    // The context first: it creates (or finds) the trust manager over the delegate, and holds it, so the lookup below
    // returns that same instance.
    val context = revokt.sslContext(delegate)
    val trustManager = if (delegate == null) revokt.trustManager else revokt.trustManager(delegate)
    return wire(context, trustManager)
}

/**
 * [revokt] for an engine that builds several `OkHttpClient`s for one client, as Ktor's does for each timeout: what it returns
 * wires each of them over one `SSLContext`, so they share its TLS sessions. A delegate [revokt] refuses throws here.
 */
@RevoktInternalApi
public fun okHttpWiring(
    revokt: Revokt,
    delegate: X509TrustManager?,
): (OkHttpClient.Builder) -> Unit {
    val context = revokt.sslContext(delegate)
    val trustManager = if (delegate == null) revokt.trustManager else revokt.trustManager(delegate)
    return { it.wire(context, trustManager) }
}

private fun OkHttpClient.Builder.wire(
    context: SSLContext,
    trustManager: RevoktTrustManager,
): OkHttpClient.Builder {
    sslSocketFactory(ContextSocketFactory(context, trustManager), trustManager)
    // The builder does not show its verifier; a client made from it does. After sslSocketFactory, so that this one does
    // not load the platform's trust store. It leaves the builder as it was, but for the pool OkHttp 5 puts into a builder
    // that has none, which the app's own build() would do.
    if (build().hostnameVerifier === OkHostnameVerifier) hostnameVerifier(PerHostVerifier)
    return this
}

/**
 * This client with revokt wired in over the platform's default delegate (spec §4): `newBuilder().revokt(revokt)
 * .build()`, the terminal form for a client another module configured, so no later `sslSocketFactory(...)` can replace
 * it. The new client shares this one's connection pool and dispatcher, as `newBuilder()` does; this client is unchanged.
 * A client certificate set by an earlier `sslSocketFactory(...)` is lost, as with [revokt]. It does not start revokt:
 * until `revokt.start()` the client's handshakes run the platform's checks alone.
 */
public fun OkHttpClient.withRevokt(revokt: Revokt): OkHttpClient = newBuilder().revokt(revokt).build()

/**
 * This client's `x509TrustManager` when it is revokt's and its `sslSocketFactory` is one [revokt] wired over that same
 * trust manager, else null (spec §4), for a startup assertion that no later `sslSocketFactory(...)` replaced the wiring.
 * It fails closed: a client whose factory was replaced while its revokt trust manager was kept answers null, as does
 * one that pairs a wired factory with another revokt trust manager, and one whose factory is the consumer's own wrapper
 * around the wired one, even where that wrapper still delegates to revokt's.
 */
public fun OkHttpClient.revoktTrustManager(): RevoktTrustManager? {
    val manager = x509TrustManager as? RevoktTrustManager ?: return null
    val factory =
        try {
            sslSocketFactory
        } catch (
            @Suppress("SwallowedException") e: IllegalStateException,
        ) {
            // A cleartext-only client, whose getter throws: no TLS, so no revokt.
            return null
        }
    return manager.takeIf { factory is ContextSocketFactory && factory.trustManager === it }
}
