// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.os.Build
import android.util.Log
import dev.revokt.DistrustCondition
import dev.revokt.Finding
import dev.revokt.RevoktPolicy
import dev.revokt.android.DevicePki.BASE
import dev.revokt.android.DevicePki.CT
import dev.revokt.android.DevicePki.baseCa
import dev.revokt.android.DevicePki.baseLeaf
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.net.Socket
import javax.net.ssl.SSLSocket

/**
 * The host a condition is asked about in a handshake of the image's own Conscrypt (spec §4.1 "The host"): the one the socket
 * was made for, and not another name of the certificate.
 */
class ConditionHostDeviceTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    private val opened = ArrayList<AutoCloseable>()

    @After
    fun closeAll() = opened.asReversed().forEach { it.close() }

    private val server by lazy { TlsServer(baseLeaf.chain, baseLeaf.keys.private).also { opened += it } }

    /** `!cert.isIssuer && host.dns == [named]`, asked in a handshake over a socket made for [host]: whether each hit rested on an unknown. */
    private fun hits(
        named: String,
        host: String,
    ): List<Boolean> {
        val condition =
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"one host",""" +
                    """"axes":{"cert.isIssuer":[false,true],"host.dns":[["$named"]]},"distrusts":"8"}""",
            )
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .distrustWhen(condition)
                .build()
        val revokt = deviceBuilder().policy(policy).build().also { opened += AutoCloseable(it::close) }
        revokt.start()
        val events = Events(revokt).also { opened += it }
        val factory = revokt.sslContext(DevicePki.trustManagerOver(baseCa.certificate)).socketFactory
        (factory.createSocket(Socket(loopback, server.port), host, server.port, true) as SSLSocket).use {
            it.soTimeout = TIMEOUT_MILLIS
            it.startHandshake()
        }
        val event = events.next()
        assertEquals(host, event.host)
        return event.verdict.findings
            .filterIsInstance<Finding.DistrustedCertificate>()
            .map { it.restedOnUnknown }
    }

    @Test
    fun aSocketsHostIsTheOneAConditionIsAskedAbout() {
        assertEquals("the socket's host", listOf(false), hits(BASE, BASE))
        assertEquals("another name of the certificate", emptyList<Boolean>(), hits(CT, BASE))
        assertEquals("an address is no name", emptyList<Boolean>(), hits(BASE, "127.0.0.1"))
        Log.i(DEVICE_TAG, "API ${Build.VERSION.SDK_INT}: a condition is asked about the socket's host")
    }

    private companion object {
        const val TIMEOUT_MILLIS = 30_000
    }
}
