// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.net.ssl.SSLSockets
import android.os.Build
import dev.revokt.RevoktPolicy
import dev.revokt.android.DevicePki.baseCa
import dev.revokt.android.DevicePki.baseLeaf
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.util.Collections
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * `ResumedSessionDeviceTest` of test-plan.md "0.3 Android, OkHttp and Ktor rows" [emulator] (§8 "Resumed sessions"): the
 * platform's Conscrypt resumes a TLS session without calling the trust manager, and `Revokt.sslContext` resumes none
 * across a change of the policy, on TLS 1.2 and 1.3. Under `OBSERVE`: `evaluations` tells a full handshake from a
 * resumed one.
 */
class ResumedSessionDeviceTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    private val opened = ArrayList<AutoCloseable>()

    @After
    fun closeAll() = opened.asReversed().forEach { it.close() }

    private val delegate: X509TrustManager = DevicePki.trustManagerOver(baseCa.certificate)

    private fun revokt(): Revokt = deviceBuilder().build().also { opened += it }.apply { start() }

    private fun server(tls12Only: Boolean): TlsServer =
        TlsServer(baseLeaf.chain, baseLeaf.keys.private, tls12Only, ::withTickets).also { opened += it }

    /** Session tickets, the only way TLS 1.3 resumes: off by default on both sides, and on where OkHttp is the client. */
    private fun withTickets(socket: SSLSocket) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) SSLSockets.setUseSessionTickets(socket, true)
    }

    /** One request over a new connection of [context], its answer read to the end, a TLS 1.3 ticket included. */
    private fun request(
        context: SSLContext,
        server: TlsServer,
    ) {
        (context.socketFactory.createSocket(HOST, server.port) as SSLSocket).use {
            it.soTimeout = TIMEOUT_MILLIS
            withTickets(it)
            it.outputStream.write("GET / HTTP/1.1\r\nHost: $HOST\r\n\r\n".toByteArray())
            it.outputStream.flush()
            assertTrue(it.inputStream.readBytes().isNotEmpty())
        }
    }

    private fun resumesUntilTheChange(tls12Only: Boolean) {
        val revokt = revokt()
        val server = server(tls12Only)
        val context = revokt.sslContext(delegate)
        repeat(2) { request(context, server) }
        assertEquals("the second connection resumed", 1L, revokt.counters().evaluations)
        revokt.policy = RevoktPolicy.STRICT
        request(context, server)
        assertEquals("the policy changed: a full handshake", 2L, revokt.counters().evaluations)
    }

    @Test
    fun tls12SessionIsNotResumedAcrossAPolicyChange() = resumesUntilTheChange(tls12Only = true)

    @Test
    fun tls13SessionIsNotResumedAcrossAPolicyChange() {
        assumeTrue("TLS 1.3 is on by default from API 29", Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
        resumesUntilTheChange(tls12Only = false)
    }

    /** Why the context is replaced, not its sessions invalidated: the platform's cached session refuses it. */
    @Test
    fun cachedClientSessionCannotBeInvalidated() {
        val server = server(tls12Only = true)
        val context = revokt().sslContext(delegate)
        request(context, server)
        val sessions = context.clientSessionContext
        val cached = Collections.list(sessions.ids).mapNotNull(sessions::getSession)
        assertTrue(cached.isNotEmpty())
        assertThrows(UnsupportedOperationException::class.java) { cached.first().invalidate() }
    }

    private companion object {
        const val HOST = "127.0.0.1"
        const val TIMEOUT_MILLIS = 30_000
    }
}
