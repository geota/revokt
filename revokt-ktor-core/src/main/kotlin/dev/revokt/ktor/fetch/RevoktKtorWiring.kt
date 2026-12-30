// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The public FQN is dev.revokt.ktor.RevoktKtorWiring, and the file sits under fetch/ so that the protected path
// **/fetch/** covers it (CONTRIBUTING §5): it decides which clients the fetcher refuses.
@file:Suppress("InvalidPackageDeclaration")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.ktor

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.RevoktHostnameVerifiers
import dev.revokt.jsse.RevoktSocketFactories
import dev.revokt.jsse.RevoktTrustManager
import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngineConfig
import java.lang.reflect.InvocationTargetException
import java.util.WeakHashMap
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSocketFactory

/**
 * Which Ktor clients run a revokt trust manager, for the self-lockout R (spec §4 `http`, §5.4 "The fetcher", §10 "No
 * self-lockout"): `KtorHttpFetcher` refuses such a client at `Revokt.Builder.build()` and at each fetch.
 *
 * The adapters (`revokt-ktor-okhttp`, `-java`, `-cio`, `-android`) call [markWired] from the `engine { }` block they
 * add, on the engine configuration that block receives, which is the one the client's engine is built from. A later
 * consumer block that replaces the TLS leaves the mark, so such a client stays refused (failing closed). Two engine
 * settings are read directly too, by reflection, so a client wired by hand is refused without the adapter: a CIO
 * engine's `https.trustManager` that is a `RevoktTrustManager`, and an OkHttp engine's `preconfigured` client wired
 * with revokt (its `x509TrustManager` a `RevoktTrustManager`, or its socket factory one revokt made: `.revokt(...)`'s
 * or a bare `sslContext()` one), which the engine builds its own client from. A trust manager or socket factory set
 * inside an engine's `config { }` lambda (OkHttp's, Java's) or Android's `sslManager` is out of reach: a consumer that
 * wires a revokt one there by hand is not detected.
 *
 * `@RevoktInternalApi`: the adapters call it; a consumer has nothing to mark.
 */
@RevoktInternalApi
public object RevoktKtorWiring {
    // Identity keys (no engine configuration overrides equals), held weakly: a dropped client is forgotten.
    private val wired = WeakHashMap<HttpClientEngineConfig, Unit>()

    /** Marks [engineConfig] as wired to a revokt trust manager by an adapter. */
    public fun markWired(engineConfig: HttpClientEngineConfig) {
        synchronized(wired) { wired[engineConfig] = Unit }
    }

    /** Whether [client]'s engine runs a revokt trust manager, as far as this module can tell (see the class KDoc). */
    internal fun isWired(client: HttpClient): Boolean {
        val config = client.engine.config
        return synchronized(wired) { config in wired } ||
            cioTrustManager(config) is RevoktTrustManager ||
            okHttpPreconfigured(config)?.let(::isRevoktWired) == true
    }
}

/** The CIO engine's `https.trustManager`, read by reflection (this module does not depend on CIO); null otherwise. */
private fun cioTrustManager(config: HttpClientEngineConfig): Any? {
    if (config.javaClass.name != CIO_ENGINE_CONFIG) return null
    // A CIO version whose accessors moved fails closed: the read throws, and so does the check that called it.
    val https = config.javaClass.getMethod("getHttps").invoke(config)
    return https.javaClass.getMethod("getTrustManager").invoke(https)
}

/**
 * The OkHttp engine's `preconfigured` `OkHttpClient`, read by reflection (this module depends on neither OkHttp nor the
 * engine); null for another engine or none set. The engine builds its client from it with `newBuilder()`, so that
 * client's TLS and hostname verifier are the engine's unless a `config { }` lambda replaces them.
 */
internal fun okHttpPreconfigured(config: HttpClientEngineConfig): Any? {
    if (config.javaClass.name != OKHTTP_ENGINE_CONFIG) return null
    return config.javaClass.getMethod("getPreconfigured").invoke(config)
}

/**
 * Whether the `OkHttpClient` [client] is wired with revokt: its `x509TrustManager` is a `RevoktTrustManager`, or its
 * socket factory is one revokt made ([RevoktSocketFactories]: revokt-okhttp's `.revokt(...)` factory, or one a revokt
 * instance's `sslContext()` handed out), whatever trust manager it is paired with (as `OkHttpFetcher`'s self-lockout R
 * reads a base client, B46). A cleartext-only client has no socket factory.
 */
private fun isRevoktWired(client: Any): Boolean {
    if (client.javaClass.getMethod("x509TrustManager").invoke(client) is RevoktTrustManager) return true
    val factory =
        try {
            client.javaClass.getMethod("sslSocketFactory").invoke(client)
        } catch (e: InvocationTargetException) {
            // OkHttp's getter throws IllegalStateException for a cleartext-only client; anything else propagates.
            if (e.cause !is IllegalStateException) throw e
            null
        }
    return factory is SSLSocketFactory && RevoktSocketFactories.isRevokts(factory)
}

/**
 * Whether the OkHttp engine's `preconfigured` client of [config] replaces OkHttp's default hostname verifier (spec §4
 * `http` R, as `OkHttpFetcher` reads its base client); false for another engine or none set.
 */
internal fun preconfiguredVerifierReplaced(config: HttpClientEngineConfig): Boolean {
    val client = okHttpPreconfigured(config) ?: return false
    val verifier = client.javaClass.getMethod("hostnameVerifier").invoke(client)
    val default =
        Class
            .forName(OK_HOSTNAME_VERIFIER, false, client.javaClass.classLoader)
            .getField("INSTANCE")
            .get(null)
    // revokt-okhttp's verifier makes the default's check; a client whose TLS was replaced after `.revokt(...)` has it.
    return verifier !== default && !(verifier is HostnameVerifier && RevoktHostnameVerifiers.isRevokts(verifier))
}

private const val CIO_ENGINE_CONFIG = "io.ktor.client.engine.cio.CIOEngineConfig"
private const val OKHTTP_ENGINE_CONFIG = "io.ktor.client.engine.okhttp.OkHttpConfig"
private const val OK_HOSTNAME_VERIFIER = "okhttp3.internal.tls.OkHostnameVerifier"
