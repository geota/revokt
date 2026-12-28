// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.okhttp

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.RevoktSocketFactories
import dev.revokt.jsse.RevoktTrustManager
import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory

/**
 * [context]'s socket factory, holding [context] itself (spec §4 `sslContext`, trust-managers.md). `revokt.sslContext`
 * memoises each context through a `WeakReference`, OkHttp keeps only the client's `SSLSocketFactory`, and the
 * context's factory does not reference the `SSLContext`; a client holding the bare factory would let the
 * memo entry die, and the next `sslContext(delegate)` would build a new context with its own TLS session cache. Every
 * `SocketFactory` method is the context's factory's, so the sockets are the context's own; the server-side
 * `createSocket(Socket, InputStream, Boolean)`, which API 28 does not have, keeps `SSLSocketFactory`'s default.
 *
 * It records itself in [RevoktSocketFactories], beside the factory it wraps, so every fetcher's self-lockout R refuses
 * a `.revokt(...)` client's factory, whatever trust manager it is paired with or wherever it is set (spec §10 "No
 * self-lockout", trust-managers.md). [trustManager] is [context]'s own, the one its handshakes run, so
 * `revoktTrustManager()` can tell the pair `.revokt(...)` wired from this factory beside another trust manager.
 */
internal class ContextSocketFactory(
    val context: SSLContext,
    val trustManager: RevoktTrustManager,
) : SSLSocketFactory() {
    private val factory: SSLSocketFactory = context.socketFactory

    init {
        RevoktSocketFactories.record(this)
    }

    override fun getDefaultCipherSuites(): Array<String> = factory.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = factory.supportedCipherSuites

    override fun createSocket(): Socket = factory.createSocket()

    override fun createSocket(
        s: Socket?,
        host: String?,
        port: Int,
        autoClose: Boolean,
    ): Socket = factory.createSocket(s, host, port, autoClose)

    override fun createSocket(
        host: String?,
        port: Int,
    ): Socket = factory.createSocket(host, port)

    override fun createSocket(
        host: String?,
        port: Int,
        localHost: InetAddress?,
        localPort: Int,
    ): Socket = factory.createSocket(host, port, localHost, localPort)

    override fun createSocket(
        host: InetAddress?,
        port: Int,
    ): Socket = factory.createSocket(host, port)

    override fun createSocket(
        address: InetAddress?,
        port: Int,
        localAddress: InetAddress?,
        localPort: Int,
    ): Socket = factory.createSocket(address, port, localAddress, localPort)

    override fun toString(): String = "ContextSocketFactory(${context.protocol}, ${context.provider.name})"
}
