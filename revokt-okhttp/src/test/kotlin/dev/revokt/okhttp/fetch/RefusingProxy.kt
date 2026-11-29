// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp.fetch

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.util.Collections

/**
 * A loopback HTTP proxy on `127.0.0.1` that answers every `CONNECT` with a 407 and a Basic challenge, and closes the
 * connection, recording each request's head (the request line and the header lines). No tunnel is ever opened.
 */
internal class RefusingProxy : AutoCloseable {
    val seen: MutableList<List<String>> = Collections.synchronizedList(ArrayList())

    private val server = ServerSocket(0, 0, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
    private val acceptor =
        Thread({
            while (true) {
                val socket =
                    try {
                        server.accept()
                    } catch (ignored: IOException) {
                        // close() closed the server socket.
                        break
                    }
                socket.use {
                    val reader = it.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                    seen.add(generateSequence { reader.readLine() }.takeWhile { line -> line.isNotEmpty() }.toList())
                    it.getOutputStream().apply {
                        write(REFUSAL.toByteArray(Charsets.ISO_8859_1))
                        flush()
                    }
                }
            }
        }, "refusing-proxy").also {
            it.isDaemon = true
            it.start()
        }

    val proxy: Proxy get() = Proxy(Proxy.Type.HTTP, InetSocketAddress(server.inetAddress, server.localPort))

    /** The `Proxy-Authorization` values the proxy was sent, one per request that carried one. */
    fun credentials(): List<String> =
        synchronized(seen) {
            seen.flatten().filter { it.startsWith("Proxy-Authorization:", ignoreCase = true) }
        }

    override fun close() {
        server.close()
        acceptor.join(TIMEOUT_MILLIS)
    }

    private companion object {
        const val TIMEOUT_MILLIS = 5_000L
        const val REFUSAL =
            "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"revokt\"\r\n" +
                "Content-Length: 0\r\nConnection: close\r\n\r\n"
    }
}
