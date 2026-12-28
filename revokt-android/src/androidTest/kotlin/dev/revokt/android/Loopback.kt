// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedKeyManager
import kotlin.concurrent.thread

/** The loopback address every server here binds, `127.0.0.1`. */
internal val loopback: InetAddress = InetAddress.getByAddress(DevicePki.LOOPBACK)

/** A response: [status], then [headers] (`Name: value`), `Content-Length` and `Connection: close`, and [body] (ASCII). */
internal fun head(
    status: Int,
    vararg headers: String,
    body: String = "",
): String =
    "HTTP/1.1 $status revokt\r\n" + headers.joinToString("") { "$it\r\n" } +
        "Content-Length: ${body.length}\r\nConnection: close\r\n\r\n" + body

/** Reads an HTTP head up to its blank line, or null when the peer closed or failed first. */
internal fun readHead(input: InputStream): String? {
    val out = ByteArrayOutputStream()
    var matched = 0
    while (matched < 4) {
        val b =
            try {
                input.read()
            } catch (e: IOException) {
                return null
            }
        if (b < 0 || out.size() > MAX_HEAD) return null
        out.write(b)
        matched =
            if (b == "\r\n\r\n"[matched].code) {
                matched + 1
            } else if (b == '\r'.code) {
                1
            } else {
                0
            }
    }
    return out.toString(Charsets.ISO_8859_1.name())
}

private const val MAX_HEAD = 16_384

/**
 * A loopback HTTPS server on the platform's TLS (Conscrypt): it presents [chain] with [key], whatever the client asks,
 * and answers each request with [answer]'s head, then closes the connection. [tls12Only] limits it to TLS 1.2, whose
 * session IDs show a resumption. [prepare] runs on each accepted socket before its handshake. It records every completed
 * handshake's session ID and every request line.
 */
internal class TlsServer(
    chain: List<X509Certificate>,
    key: PrivateKey,
    tls12Only: Boolean = false,
    private val prepare: (SSLSocket) -> Unit = {},
    private val answer: (requestLine: String) -> String = { head(200) },
) : AutoCloseable {
    val requests: MutableList<String> = Collections.synchronizedList(ArrayList())
    val sessionIds: MutableList<String> = Collections.synchronizedList(ArrayList())
    val handshakes = AtomicInteger()

    private val server: SSLServerSocket =
        SSLContext
            .getInstance("TLS")
            .apply { init(arrayOf(FixedKeyManager(chain, key)), null, null) }
            .serverSocketFactory
            .createServerSocket(0, BACKLOG, loopback) as SSLServerSocket

    init {
        if (tls12Only) server.enabledProtocols = arrayOf("TLSv1.2")
        thread(name = "tls-server", isDaemon = true) {
            while (!server.isClosed) {
                val socket =
                    try {
                        server.accept() as SSLSocket
                    } catch (e: IOException) {
                        break
                    }
                thread(name = "tls-server-connection", isDaemon = true) { serve(socket) }
            }
        }
    }

    val port: Int get() = server.localPort

    private fun serve(socket: SSLSocket) {
        socket.use { s ->
            try {
                s.soTimeout = TIMEOUT_MILLIS
                prepare(s)
                s.startHandshake()
                handshakes.incrementAndGet()
                sessionIds += s.session.id.joinToString("") { "%02x".format(it) }
                val request = readHead(s.inputStream) ?: return
                val line = request.substringBefore("\r\n")
                requests += line
                s.outputStream.write(answer(line).toByteArray(Charsets.ISO_8859_1))
                s.outputStream.flush()
            } catch (e: IOException) {
                // The client refused the handshake or hung up: nothing to answer.
            }
        }
    }

    override fun close() {
        server.close()
    }

    private companion object {
        const val BACKLOG = 50
        const val TIMEOUT_MILLIS = 30_000
    }
}

/**
 * A loopback server that never finishes an answer: each connection gets [prefix], then one byte every 50 ms, so a read
 * timeout never fires. It speaks TLS when it has a [leaf]. With [awaitRequest] it first reads a request head; with
 * [tunnel] it then grants the `CONNECT` it read and waits for the tunnel's first byte.
 */
internal class DripServer(
    private val prefix: ByteArray,
    leaf: DevicePki.Leaf? = null,
    private val awaitRequest: Boolean = true,
    private val tunnel: Boolean = false,
) : AutoCloseable {
    val connections = AtomicInteger()

    private val server: ServerSocket =
        if (leaf == null) {
            ServerSocket(0, BACKLOG, loopback)
        } else {
            SSLContext
                .getInstance("TLS")
                .apply { init(arrayOf(FixedKeyManager(leaf.chain, leaf.keys.private)), null, null) }
                .serverSocketFactory
                .createServerSocket(0, BACKLOG, loopback)
        }

    init {
        thread(name = "drip-server", isDaemon = true) {
            while (!server.isClosed) {
                val socket =
                    try {
                        server.accept()
                    } catch (e: IOException) {
                        break
                    }
                connections.incrementAndGet()
                thread(name = "drip-server-connection", isDaemon = true) { socket.use(::drip) }
            }
        }
    }

    val port: Int get() = server.localPort

    private fun drip(socket: Socket) {
        try {
            if (awaitRequest && readHead(socket.getInputStream()) == null) return
            val out = socket.getOutputStream()
            if (tunnel) {
                out.write("HTTP/1.1 200 OK\r\n\r\n".toByteArray())
                if (socket.getInputStream().read() < 0) return
            }
            out.write(prefix)
            while (!server.isClosed) {
                out.write('a'.code)
                out.flush()
                Thread.sleep(GAP_MILLIS)
            }
        } catch (e: IOException) {
            // The client hung up.
        }
    }

    override fun close() {
        server.close()
    }

    companion object {
        private const val BACKLOG = 50
        private const val GAP_MILLIS = 50L

        /** The header of a 16 KiB TLS handshake record. */
        val TLS_RECORD_HEADER: ByteArray = byteArrayOf(0x16, 3, 3, 0x40, 0)

        /** A gzip header up to its file name (FLG = FNAME), which ends at the first zero byte. */
        val GZIP_FILE_NAME: ByteArray = byteArrayOf(0x1f, 0x8b.toByte(), 8, 8, 0, 0, 0, 0, 0, 0)
    }
}

/**
 * A loopback HTTP proxy that answers each `CONNECT` with [answer]: a head other than a 200 is written and the connection
 * closed; a 200 opens a tunnel to the target port on the loopback address. It records every request line.
 */
internal class HttpProxy(
    private val answer: (requestLine: String) -> String,
) : AutoCloseable {
    val requests: MutableList<String> = Collections.synchronizedList(ArrayList())

    private val server = ServerSocket(0, BACKLOG, loopback)

    init {
        thread(name = "http-proxy", isDaemon = true) {
            while (!server.isClosed) {
                val socket =
                    try {
                        server.accept()
                    } catch (e: IOException) {
                        break
                    }
                thread(name = "http-proxy-connection", isDaemon = true) { serve(socket) }
            }
        }
    }

    val port: Int get() = server.localPort

    private fun serve(client: Socket) {
        client.use { c ->
            val request = readHead(c.getInputStream()) ?: return
            val line = request.substringBefore("\r\n")
            requests += line
            val response = answer(line)
            c.getOutputStream().write(response.toByteArray(Charsets.ISO_8859_1))
            c.getOutputStream().flush()
            if (!response.startsWith("HTTP/1.1 200")) return
            val port = line.split(' ')[1].substringAfterLast(':').toInt()
            Socket(loopback, port).use { origin ->
                val up =
                    thread(
                        name = "http-proxy-up",
                        isDaemon = true,
                    ) { pump(c.getInputStream(), origin.getOutputStream()) }
                pump(origin.getInputStream(), c.getOutputStream())
                up.join(TIMEOUT_MILLIS)
            }
        }
    }

    private fun pump(
        from: InputStream,
        to: OutputStream,
    ) {
        try {
            val buffer = ByteArray(BUFFER)
            while (true) {
                val n = from.read(buffer)
                if (n < 0) break
                to.write(buffer, 0, n)
                to.flush()
            }
        } catch (e: IOException) {
            // Either side hung up: the tunnel ends.
        }
    }

    override fun close() {
        server.close()
    }

    private companion object {
        const val BACKLOG = 50
        const val BUFFER = 8_192
        const val TIMEOUT_MILLIS = 30_000L
    }
}

/** A key manager that offers [chain] and [key] for every server key type, so a server presents exactly [chain]. */
private class FixedKeyManager(
    private val chain: List<X509Certificate>,
    private val key: PrivateKey,
) : X509ExtendedKeyManager() {
    override fun chooseServerAlias(
        keyType: String?,
        issuers: Array<out Principal>?,
        socket: Socket?,
    ): String = ALIAS

    override fun chooseEngineServerAlias(
        keyType: String?,
        issuers: Array<out Principal>?,
        engine: SSLEngine?,
    ): String = ALIAS

    override fun getServerAliases(
        keyType: String?,
        issuers: Array<out Principal>?,
    ): Array<String> = arrayOf(ALIAS)

    override fun getCertificateChain(alias: String?): Array<X509Certificate> = chain.toTypedArray()

    override fun getPrivateKey(alias: String?): PrivateKey = key

    override fun chooseClientAlias(
        keyType: Array<out String>?,
        issuers: Array<out Principal>?,
        socket: Socket?,
    ): String? = null

    override fun getClientAliases(
        keyType: String?,
        issuers: Array<out Principal>?,
    ): Array<String>? = null

    private companion object {
        const val ALIAS = "server"
    }
}
