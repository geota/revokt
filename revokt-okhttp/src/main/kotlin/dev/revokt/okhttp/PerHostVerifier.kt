// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.okhttp

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.RevoktHostnameVerifiers
import okhttp3.internal.tls.OkHostnameVerifier
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSession

/**
 * OkHttp's default hostname check, as another object. OkHttp sends a request for a second host over an open HTTP/2
 * connection only when the client's verifier is `OkHostnameVerifier` itself (`RealConnection.isEligible`), so with this
 * one every host gets its own handshake, and the policy its question (spec §5.1 "Shared connections").
 *
 * One object for all clients: OkHttp compares verifiers when it looks for a pooled connection. It records itself in
 * [RevoktHostnameVerifiers], where `revokt-ktor-core` finds it.
 */
internal object PerHostVerifier : HostnameVerifier {
    init {
        RevoktHostnameVerifiers.record(this)
    }

    override fun verify(
        hostname: String,
        session: SSLSession,
    ): Boolean = OkHostnameVerifier.verify(hostname, session)
}
