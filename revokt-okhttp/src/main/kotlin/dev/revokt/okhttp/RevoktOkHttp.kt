// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// Spec §4: the binding extensions are top-level under @file:JvmName("RevoktOkHttp"); the builder form is
// RevoktOkHttp.install(builder, revokt, delegate?) from Java (spec §3 module table).
@file:JvmName("RevoktOkHttp")

package dev.revokt.okhttp

import dev.revokt.jsse.Revokt
import dev.revokt.jsse.RevoktTrustManager
import okhttp3.OkHttpClient
import javax.net.ssl.X509TrustManager

/**
 * Wires revokt into this builder (spec §4): its TLS becomes `revokt.sslContext(delegate)`, whose only trust manager is
 * `revokt.trustManager(delegate)`, and that trust manager is the client's `x509TrustManager`, so OkHttp's
 * `CertificatePinner` and `Handshake.peerCertificates` clean the chain over the same trust manager that verified it.
 * Java: `RevoktOkHttp.install(builder, revokt)` and `RevoktOkHttp.install(builder, revokt, delegate)`.
 *
 * - **The delegate.** A null [delegate] is `revokt.trustManager`, the single instance over the platform's default
 *   delegate, so every client wired without one shares that instance and counts once toward `maxTrustManagers`; only
 *   distinct explicit delegates create further instances. A delegate `revokt.trustManager(delegate)` refuses throws
 *   as it does there.
 * - **Call it last.** A later `sslSocketFactory(...)` on this builder (a debug-proxy or pinning module) silently
 *   replaces revokt, and [revoktTrustManager] then answers null; [withRevokt] is the terminal form.
 * - **The `SSLContext`.** The client holds the context for as long as it lives, so `revokt.sslContext(delegate)`
 *   returns that same context, and its TLS session cache, to every client wired over the delegate meanwhile (spec
 *   trust-managers.md: the memo holds each context weakly).
 * - **Key managers.** The context has none: a client certificate set by an earlier `sslSocketFactory(...)` is
 *   replaced too.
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
    return sslSocketFactory(ContextSocketFactory(context), trustManager)
}

/**
 * This client with revokt wired in over the platform's default delegate (spec §4): `newBuilder().revokt(revokt)
 * .build()`, the terminal form for a client another module configured, so no later `sslSocketFactory(...)` can replace
 * it. The new client shares this one's connection pool and dispatcher, as `newBuilder()` does; this client is unchanged.
 */
public fun OkHttpClient.withRevokt(revokt: Revokt): OkHttpClient = newBuilder().revokt(revokt).build()

/**
 * This client's `x509TrustManager` when it is revokt's, else null (spec §4), for a startup assertion that no later
 * `sslSocketFactory(...)` replaced the wiring.
 */
public fun OkHttpClient.revoktTrustManager(): RevoktTrustManager? = x509TrustManager as? RevoktTrustManager
