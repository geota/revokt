// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.ktor.fetch

import javax.net.ssl.SSLContext
import kotlin.test.Test
import kotlin.test.assertTrue

/** [DripServer], whose copies the fetcher tests of every module use. */
class DripServerTest {
    @Test
    fun `close returns while a client leaves a TLS flood unread (#696)`() {
        val tls = TestPki.serverContext(TestPki.loopback).serverSocketFactory
        val server = DripServer(ByteArray(1), ByteArray(8192), gapMillis = 0, awaitRequest = false, factory = tls)
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf(TestPki.recordingTrustManager()), null)
        context.socketFactory.createSocket("127.0.0.1", server.port).use { client ->
            client.getInputStream().read()
            // The server's thread fills the socket buffers, then blocks in a write.
            Thread.sleep(1_000)
            val closer = Thread { server.close() }
            closer.isDaemon = true
            closer.start()
            closer.join(5_000)
            assertTrue(!closer.isAlive, "still closing: " + closer.stackTrace.take(8).joinToString(" < "))
        }
    }
}
