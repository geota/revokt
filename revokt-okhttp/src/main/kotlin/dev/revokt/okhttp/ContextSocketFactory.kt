// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp

import java.io.InputStream
import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory

/**
 * [context]'s socket factory, holding [context] itself (spec §4 `sslContext`, trust-managers.md). `revokt.sslContext`
 * memoises each context through a `WeakReference`, OkHttp keeps only the client's `SSLSocketFactory`, and SunJSSE's
 * factory references the context's SPI rather than the `SSLContext`; a client holding the bare factory would let the
 * memo entry die, and the next `sslContext(delegate)` would build a new context with its own TLS session cache. Every
 * method is the context's factory's, so the sockets are the context's own.
 */
internal class ContextSocketFactory(
    val context: SSLContext,
) : SSLSocketFactory() {
    private val factory: SSLSocketFactory = context.socketFactory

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
        s: Socket?,
        consumed: InputStream?,
        autoClose: Boolean,
    ): Socket = factory.createSocket(s, consumed, autoClose)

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
