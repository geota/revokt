// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp.fetch

import okhttp3.Interceptor
import okhttp3.Response
import okhttp3.internal.tls.OkHostnameVerifier
import java.security.cert.X509Certificate
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * The fetcher's network interceptor that matches the request's host against the connection's leaf certificate with
 * OkHttp's default verifier, before the request is written (spec §4 `http` R: the verifier is OkHttp's default). OkHttp
 * ran the call's verifier at the handshake already; this enforces the default one at fetch time, whatever verifier the
 * call ended up with: on OkHttp 5 an application interceptor can replace it per call (`Chain.withHostnameVerifier`),
 * which `Revokt.Builder.build()` cannot see. A connection with no TLS handshake, or no X.509 leaf, fails too.
 */
internal object RecheckHost : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val host = chain.request().url.host
        val handshake =
            chain.connection()?.handshake()
                ?: throw SSLPeerUnverifiedException("the fetch's connection has no TLS handshake")
        val leaf =
            handshake.peerCertificates.firstOrNull() as? X509Certificate
                ?: throw SSLPeerUnverifiedException("the fetch's connection has no X.509 peer certificate")
        // The host is never named: a URL may carry credentials, and the host is part of it.
        if (!OkHostnameVerifier.verify(host, leaf)) {
            throw SSLPeerUnverifiedException(
                "the peer certificate does not name the fetch's host (OkHttp's default verifier)",
            )
        }
        return chain.proceed(chain.request())
    }
}
