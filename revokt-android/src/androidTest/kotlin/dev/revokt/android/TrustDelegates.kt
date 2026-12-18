// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.net.http.X509TrustManagerExtensions
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

// The suite's consumer delegates. Each class is public (Kotlin `internal` compiles to public): X509TrustManagerExtensions
// finds the 3-arg checkServerTrusted and isSameTrustConfiguration by reflection, and a method of a private class would
// throw IllegalAccessException when it calls them.

/** The peer host of a handshake the platform is validating, else the engine's own peer host. */
private val SSLEngine.validatingHost: String? get() = handshakeSession?.peerHost ?: peerHost

private val Socket.validatingHost: String? get() = (this as? SSLSocket)?.handshakeSession?.peerHost

/**
 * The CT gap of android.md, simulated over a platform [root]: under Android 16's CT enforcement Conscrypt checks SCTs
 * only on a call with a host, and the hostname-only call passes no TLS SCT data, so a chain whose SCTs came in the TLS
 * extension passes the handshake's call and throws at the hostname-only one. Here the Socket and SSLEngine overloads
 * stand for the handshake's call: [root]'s hostname-aware validation at the peer host (a test chain carries no SCTs that a
 * real CT check could pass). The 3-arg call, the hostname-only one, throws for a host in [ctHosts] and is [root]'s
 * otherwise, the null-host retry included. It records each 3-arg call's host.
 */
internal class CtGapDelegate(
    private val root: X509TrustManager,
    private val ctHosts: Set<String>,
) : X509ExtendedTrustManager() {
    private val extensions = X509TrustManagerExtensions(root)
    val threeArgHosts: MutableList<String?> = Collections.synchronizedList(ArrayList())

    /** The Socket and SSLEngine overloads' calls: one per full handshake, none for a resumed one. */
    val handshakeChecks = AtomicInteger()

    fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        host: String?,
    ): List<X509Certificate> {
        threeArgHosts += host
        if (host != null && host in ctHosts) {
            throw CertificateException(
                "certificate transparency: no SCTs on the hostname-only call for $host (simulated)",
            )
        }
        return extensions.checkServerTrusted(chain, authType, host)
    }

    fun isSameTrustConfiguration(
        hostname1: String?,
        hostname2: String?,
    ): Boolean = extensions.isSameTrustConfiguration(hostname1, hostname2)

    override fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        socket: Socket?,
    ) {
        handshakeChecks.incrementAndGet()
        extensions.checkServerTrusted(chain, authType, socket?.validatingHost)
    }

    override fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        engine: SSLEngine?,
    ) {
        handshakeChecks.incrementAndGet()
        extensions.checkServerTrusted(chain, authType, engine?.validatingHost)
    }

    override fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
    ): Unit = root.checkServerTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        socket: Socket?,
    ): Unit = root.checkClientTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        engine: SSLEngine?,
    ): Unit = root.checkClientTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<X509Certificate>,
        authType: String,
    ): Unit = root.checkClientTrusted(chain, authType)

    override fun getAcceptedIssuers(): Array<X509Certificate> = root.acceptedIssuers
}

/** A plain delegate: an `X509TrustManager` with no 3-arg method, which `X509TrustManagerExtensions` refuses. */
internal class PlainDelegate(
    private val root: X509TrustManager,
) : X509TrustManager {
    override fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
    ): Unit = root.checkServerTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<X509Certificate>,
        authType: String,
    ): Unit = root.checkClientTrusted(chain, authType)

    override fun getAcceptedIssuers(): Array<X509Certificate> = root.acceptedIssuers
}

/**
 * A consumer-written delegate over [root] whose `getAcceptedIssuers()` is [anchors] ((h)'s custom-delegate rows), and
 * whose 3-arg and 5-arg `checkServerTrusted` are [root]'s through `X509TrustManagerExtensions`, the 5-arg one only
 * counted ([fiveArgCalls]): AOSP's `RootTrustManager` declares it, and revokt never calls it before M3 (android.md).
 */
internal class ScriptedDelegate(
    private val root: X509TrustManager,
    private val anchors: () -> Array<X509Certificate>? = { root.acceptedIssuers },
) : X509ExtendedTrustManager() {
    private val extensions = X509TrustManagerExtensions(root)
    val fiveArgCalls = AtomicInteger()

    fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        host: String?,
    ): List<X509Certificate> = extensions.checkServerTrusted(chain, authType, host)

    @Suppress("UNUSED_PARAMETER") // The AOSP signature; revokt must never call it.
    fun checkServerTrusted(
        chain: Array<X509Certificate>,
        ocspData: ByteArray?,
        tlsSctData: ByteArray?,
        authType: String,
        host: String?,
    ): List<X509Certificate> {
        fiveArgCalls.incrementAndGet()
        return extensions.checkServerTrusted(chain, authType, host)
    }

    override fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        socket: Socket?,
    ) {
        extensions.checkServerTrusted(chain, authType, socket?.validatingHost)
    }

    override fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        engine: SSLEngine?,
    ) {
        extensions.checkServerTrusted(chain, authType, engine?.validatingHost)
    }

    override fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
    ): Unit = root.checkServerTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        socket: Socket?,
    ): Unit = root.checkClientTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        engine: SSLEngine?,
    ): Unit = root.checkClientTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<X509Certificate>,
        authType: String,
    ): Unit = root.checkClientTrusted(chain, authType)

    override fun getAcceptedIssuers(): Array<X509Certificate>? = anchors()
}

/**
 * A plain delegate whose platform accepts every chain, its accepted issuers [anchors]: the platform completing what
 * revokt's walker may not, as Conscrypt's intermediate index completes an omitted intermediate or a retired root's
 * cross-certificate (android.md "The named residual"). A minted chain cannot fill that index on demand, so the rows
 * that need it stand in for it with this delegate.
 */
internal class AcceptingPlainDelegate(
    private val anchors: List<X509Certificate>,
) : X509TrustManager {
    override fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
    ) = Unit

    override fun checkClientTrusted(
        chain: Array<X509Certificate>,
        authType: String,
    ) = Unit

    override fun getAcceptedIssuers(): Array<X509Certificate> = anchors.toTypedArray()
}
