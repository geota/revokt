// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The public FQN is dev.revokt.ktor.RevoktKtorWiring, and the file sits under fetch/ so that the protected path
// **/fetch/** covers it (CONTRIBUTING §5): it decides which clients the fetcher refuses.
@file:Suppress("InvalidPackageDeclaration")

package dev.revokt.ktor

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.RevoktTrustManager
import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngineConfig
import java.util.WeakHashMap

/**
 * Which Ktor clients run a revokt trust manager, for the self-lockout R (spec §4 `http`, §5.4 "The fetcher", §10 "No
 * self-lockout"): `KtorHttpFetcher` refuses such a client at `Revokt.Builder.build()` and at each fetch.
 *
 * The adapters (`revokt-ktor-okhttp`, `-java`, `-cio`, `-android`) call [markWired] from the `engine { }` block they
 * add, on the engine configuration that block receives, which is the one the client's engine is built from. A later
 * consumer block that replaces the TLS leaves the mark, so such a client stays refused (failing closed). A CIO engine's
 * `https.trustManager` is read directly too, so a CIO client the consumer pointed at a revokt trust manager by hand is
 * refused without the adapter. On the other engines the trust manager sits inside the engine's own client, which
 * ktor-client-core cannot reach: a consumer that wires a revokt trust manager there by hand is not detected.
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
        return synchronized(wired) { config in wired } || cioTrustManager(config) is RevoktTrustManager
    }
}

/** The CIO engine's `https.trustManager`, read by reflection (this module does not depend on CIO); null otherwise. */
private fun cioTrustManager(config: HttpClientEngineConfig): Any? {
    if (config.javaClass.name != CIO_ENGINE_CONFIG) return null
    // A CIO version whose accessors moved fails closed: the read throws, and so does the check that called it.
    val https = config.javaClass.getMethod("getHttps").invoke(config)
    return https.javaClass.getMethod("getTrustManager").invoke(https)
}

private const val CIO_ENGINE_CONFIG = "io.ktor.client.engine.cio.CIOEngineConfig"
