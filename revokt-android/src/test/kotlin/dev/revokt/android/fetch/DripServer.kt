// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android.fetch

import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentLinkedQueue
import javax.net.ServerSocketFactory

/**
 * A loopback server that never finishes an answer: each connection gets [prefix], then [block] again and again, every
 * [gapMillis], so a read timeout never fires; with no gap it is a flood. With [awaitRequest] it first reads up to a
 * blank line; with [tunnel] it then grants the CONNECT it read and waits for the tunnel's first byte. Over [factory], a plain socket's by default or a TLS context's. Closing it closes every connection. A copy of
 * revokt-jsse's.
 */
internal class DripServer(
    private val prefix: ByteArray,
    private val block: ByteArray = byteArrayOf('a'.code.toByte()),
    private val gapMillis: Long = 50,
    private val awaitRequest: Boolean = true,
    private val tunnel: Boolean = false,
    factory: ServerSocketFactory = ServerSocketFactory.getDefault(),
) : AutoCloseable {
    private val sockets = ConcurrentLinkedQueue<Socket>()
    private val server: ServerSocket =
        factory.createServerSocket(0, 0, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))

    val port: Int get() = server.localPort
    val url: String get() = "https://127.0.0.1:$port/x"

    init {
        daemon {
            while (true) {
                val socket = server.accept()
                sockets.add(socket)
                daemon {
                    socket.use {
                        // Else close() waits for good for the lock of a TLS write that the client does not read (#696).
                        it.setSoLinger(true, 0)
                        drip(it)
                    }
                }
            }
        }
    }

    private fun drip(socket: Socket) {
        if (awaitRequest) {
            val input = socket.getInputStream()
            var last = 0
            while (last != END_OF_HEAD) {
                val b = input.read()
                if (b < 0) return
                last = (last shl Byte.SIZE_BITS) or b
            }
        }
        val out = socket.getOutputStream()
        if (tunnel) {
            out.write("HTTP/1.1 200 OK\r\n\r\n".encodeToByteArray())
            // The client may read ahead of the grant, so nothing of the tunnel is sent before it speaks.
            if (socket.getInputStream().read() < 0) return
        }
        out.write(prefix)
        while (true) {
            out.write(block)
            out.flush()
            if (gapMillis > 0) Thread.sleep(gapMillis)
        }
    }

    override fun close() {
        server.close()
        for (socket in sockets) socket.close()
    }

    companion object {
        /** CR LF CR LF. */
        private const val END_OF_HEAD = 0x0D0A0D0A

        /** The header of a 16 KiB TLS handshake record. */
        val TLS_RECORD_HEADER: ByteArray = byteArrayOf(0x16, 3, 3, 0x40, 0)

        /** A gzip header up to its file name (FLG = FNAME), which ends at the first zero byte. */
        val GZIP_FILE_NAME: ByteArray = byteArrayOf(0x1f, 0x8b.toByte(), 8, 8, 0, 0, 0, 0, 0, 0)

        private fun daemon(body: () -> Unit) {
            Thread {
                try {
                    body()
                } catch (_: IOException) {
                    // The peer or close() ended the connection.
                }
            }.apply {
                name = "drip-server"
                isDaemon = true
                start()
            }
        }
    }
}
