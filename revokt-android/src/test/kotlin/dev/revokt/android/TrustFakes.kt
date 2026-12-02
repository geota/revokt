// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/**
 * A plain delegate (no 3-arg `checkServerTrusted`, so `X509TrustManagerExtensions` refuses it): its 2-arg call accepts
 * every chain unless [refuse] is set, and its anchors are [anchors]' answer. Top level and public in bytecode, as a
 * consumer's trust manager is.
 */
internal class PlainDelegate(
    var anchors: () -> Array<X509Certificate>,
) : X509TrustManager {
    /** The authTypes of the 2-arg calls, in order. */
    val calls = ArrayList<String?>()

    var refuse: Boolean = false

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ) {
        calls += authType
        if (refuse) throw CertificateException("refused by the plain delegate")
    }

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = throw CertificateException("no client certificates")

    override fun getAcceptedIssuers(): Array<X509Certificate> = anchors()
}

/**
 * An extended delegate as `X509TrustManagerExtensions` duck-types one, like Android's `RootTrustManager`: it declares the
 * public 3-arg `checkServerTrusted`, which returns [verified] (the platform's verified chain), and
 * `isSameTrustConfiguration`. Its 2-arg call is recorded too.
 */
internal class ExtendedDelegate(
    var verified: (host: String?) -> List<X509Certificate>,
    private val anchors: Array<X509Certificate>,
) : X509TrustManager {
    /** Each call, in order: `"two"`, or `"three:<authType>:<host>"`. */
    val calls = ArrayList<String>()

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ) {
        calls += "two"
    }

    fun checkServerTrusted(
        // The signature X509TrustManagerExtensions looks up; the fake answers from [verified] alone.
        @Suppress("UnusedParameter") chain: Array<X509Certificate>?,
        authType: String?,
        host: String?,
    ): List<X509Certificate> {
        calls += "three:$authType:$host"
        return verified(host)
    }

    fun isSameTrustConfiguration(
        hostname1: String?,
        hostname2: String?,
    ): Boolean = hostname1 == hostname2

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = throw CertificateException("no client certificates")

    override fun getAcceptedIssuers(): Array<X509Certificate> = anchors
}

/**
 * An `X509ExtendedTrustManager` that also declares the public 3-arg `checkServerTrusted` `X509TrustManagerExtensions`
 * looks up, which returns [verified]: its own Socket and SSLEngine overloads run at flow step 1, so they bind the host.
 */
internal class ExtendedX509Delegate(
    var verified: (host: String?) -> List<X509Certificate>,
    private val anchors: Array<X509Certificate>,
) : X509ExtendedTrustManager() {
    /** Each call, in order: `"two"`, `"socket:<authType>"`, `"engine:<authType>"` or `"three:<authType>:<host>"`. */
    val calls = ArrayList<String>()

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ) {
        calls += "two"
    }

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ) {
        calls += "socket:$authType"
    }

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ) {
        calls += "engine:$authType"
    }

    fun checkServerTrusted(
        // The signature X509TrustManagerExtensions looks up; the fake answers from [verified] alone.
        @Suppress("UnusedParameter") chain: Array<X509Certificate>?,
        authType: String?,
        host: String?,
    ): List<X509Certificate> {
        calls += "three:$authType:$host"
        return verified(host)
    }

    fun isSameTrustConfiguration(
        hostname1: String?,
        hostname2: String?,
    ): Boolean = hostname1 == hostname2

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = throw CertificateException("no client certificates")

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ): Unit = throw CertificateException("no client certificates")

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ): Unit = throw CertificateException("no client certificates")

    override fun getAcceptedIssuers(): Array<X509Certificate> = anchors
}
