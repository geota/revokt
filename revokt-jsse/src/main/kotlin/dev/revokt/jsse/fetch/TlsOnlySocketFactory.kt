// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.fetch

import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * The platform's [delegate], refusing, with an `SSLException` that closes the socket, any socket that is not an
 * `SSLSocket` or that already carries an endpoint identification algorithm. A handshake runs on the delegate's sockets,
 * its trust manager and nothing else (spec §3 `HttpFetcher`). With the algorithm unset, `HttpsURLConnection` checks the
 * host against the session's peer certificate after every handshake, full or resumed (see [RefusingHostnameVerifier]);
 * with it preset, `HttpsURLConnection` would skip that check and leave the name to the provider, which may resume a
 * session a laxer connection cached without checking it (Conscrypt does), so such a socket fails the fetch. Clearing
 * the algorithm is no remedy: SunJSSE ignores a null one. One instance per fetch, so the JDK's keep-alive cache, which
 * matches a pooled connection by socket factory identity, never hands this fetch a connection another made. Every socket
 * it layers TLS over or returns is given to [deadline], which closes it when the fetch's time is up.
 */
internal class TlsOnlySocketFactory(
    private val delegate: SSLSocketFactory,
    private val deadline: FetchDeadline,
) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    /**
     * Refused as [javax.net.SocketFactory] does by default, on which `HttpsURLConnection` makes a plain socket and has
     * TLS layered over it. The deadline can then close that one, which never waits. An `SSLSocket.close()` waits for a
     * write in progress, and a peer can block one: our request is too small to fill the send buffer, but the answers to
     * endless TLS 1.3 key update requests do.
     */
    override fun createSocket(): Socket = super.createSocket()

    override fun createSocket(
        s: Socket,
        host: String,
        port: Int,
        autoClose: Boolean,
    ): Socket {
        // The socket under the TLS one first: closing it waits for nothing the TLS socket holds.
        deadline.track(s)
        return identify(delegate.createSocket(s, host, port, autoClose))
    }

    override fun createSocket(
        host: String,
        port: Int,
    ): Socket = connected()

    override fun createSocket(
        host: String,
        port: Int,
        localHost: InetAddress,
        localPort: Int,
    ): Socket = connected()

    override fun createSocket(
        host: InetAddress,
        port: Int,
    ): Socket = connected()

    override fun createSocket(
        address: InetAddress,
        port: Int,
        localAddress: InetAddress,
        localPort: Int,
    ): Socket = connected()

    /**
     * The JDK connects through here only after layering TLS failed: a second connection, past any proxy and out of the
     * deadline's reach while it connects. Refused, the JDK throws the first failure.
     */
    private fun connected(): Nothing = throw SSLException("a fetch's socket is connected before TLS is layered over it")

    private fun identify(socket: Socket): Socket {
        // A factory that makes a plain socket would carry the request in clear: refuse it.
        if (socket !is SSLSocket) {
            socket.close()
            throw SSLException("the default SSLSocketFactory made a socket that is not an SSLSocket")
        }
        val preset = socket.sslParameters.endpointIdentificationAlgorithm
        if (!preset.isNullOrEmpty()) {
            socket.close()
            throw SSLException(
                "the default SSLSocketFactory presets endpoint identification ($preset), which would skip " +
                    "HttpsURLConnection's host check on every handshake",
            )
        }
        deadline.track(socket)
        return socket
    }
}
