// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.hidden

import java.net.Socket
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager

/**
 * A delegate whose class is not public, in a package other than the trust manager's, declaring a public
 * `isSameTrustConfiguration`: `Method.invoke` from `RevoktTrustManager` then throws `IllegalAccessException`.
 */
fun hiddenDelegate(inner: X509ExtendedTrustManager): X509ExtendedTrustManager = Hidden(inner)

private class Hidden(
    private val inner: X509ExtendedTrustManager,
) : X509ExtendedTrustManager() {
    @Suppress("unused", "FunctionOnlyReturningConstant", "UnusedParameter") // Found by reflection.
    fun isSameTrustConfiguration(
        hostname1: String?,
        hostname2: String?,
    ): Boolean = true

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ): Unit = inner.checkServerTrusted(chain, authType, socket)

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ): Unit = inner.checkServerTrusted(chain, authType, engine)

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = inner.checkServerTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ): Unit = inner.checkClientTrusted(chain, authType, socket)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ): Unit = inner.checkClientTrusted(chain, authType, engine)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = inner.checkClientTrusted(chain, authType)

    override fun getAcceptedIssuers(): Array<X509Certificate> = inner.acceptedIssuers
}
