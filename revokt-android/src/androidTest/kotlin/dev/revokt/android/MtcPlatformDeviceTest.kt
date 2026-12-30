// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.content.pm.PackageManager
import android.net.http.X509TrustManagerExtensions
import android.os.Build
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import dev.revokt.ChainSource
import dev.revokt.PathStatus
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.io.ByteArrayInputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import dev.revokt.Rule as PolicyRule

/**
 * Whether this image's own trust manager accepts a Merkle Tree Certificate under a CA the test gives it, over
 * BoringSSL's certificates (`corpus/mtc`, packaged as assets), recorded per image (spec §5.1 step 3 "MTC path"). Either
 * answer passes; what revokt does with it is asserted. An accepted one must come back as the leaf and the CA and be
 * `MTC_UNCHECKED`, and a refused one must fail the handshake with nothing evaluated.
 */
class MtcPlatformDeviceTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    private val opened = ArrayList<Revokt>()
    private val closing = ArrayList<AutoCloseable>()

    @After
    fun closeAll() {
        closing.forEach { it.close() }
        opened.forEach { it.close() }
    }

    private fun certificate(name: String): X509Certificate {
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val pem = assets.open("boringssl-f24cd3cd/$name").use { it.readBytes().decodeToString() }
        val bytes = pem.substring(pem.indexOf("-----BEGIN CERTIFICATE-----")).encodeToByteArray()
        val factory = CertificateFactory.getInstance("X.509")
        return factory.generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
    }

    /** The version of the Conscrypt system module, which updates apart from the image; null below API 29. */
    private fun conscryptModule(): String? =
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            null
        } else {
            val packages = InstrumentationRegistry.getInstrumentation().context.packageManager
            packages
                .getInstalledPackages(PackageManager.MATCH_APEX)
                .filter { it.packageName.endsWith("android.conscrypt") }
                .joinToString { "${it.packageName} ${it.longVersionCode}" }
        }

    @Test
    fun thePlatformsAnswerForAnMtcIsRecordedPerImageAndEvaluatedAsSuch() {
        val ca = certificate("ca_cert.pem")
        val leaf = certificate("cert_33_0.pem")
        val chain = arrayOf(leaf)
        val delegate = DevicePki.trustManagerOver(ca)
        assertEquals("the CA is trusted", listOf(ca), delegate.acceptedIssuers.toList())
        val answer = runCatching { X509TrustManagerExtensions(delegate).checkServerTrusted(chain, "UNKNOWN", HOST) }
        val key = runCatching { ca.publicKey.algorithm }.getOrElse { "unreadable (${it.javaClass.name})" }
        val said =
            answer.fold(
                { "accepted, with a path of ${it.size}" },
                { e -> "refused: " + generateSequence(e) { it.cause }.joinToString(" <- ") },
            )
        Log.i(
            DEVICE_TAG,
            "API ${Build.VERSION.SDK_INT}: Conscrypt module ${conscryptModule()}; an MTC under a CA in " +
                "its key store (key $key) is $said",
        )
        val revokt = deviceBuilder().build().also { opened += it }.apply { start() }
        val events = Events(revokt).also { closing += it }
        val engine = SSLContext.getDefault().createSSLEngine(HOST, PORT).apply { useClientMode = true }
        val manager = revokt.trustManager(delegate)
        if (answer.isSuccess) {
            assertEquals(listOf(leaf, ca), answer.getOrThrow())
            manager.checkServerTrusted(chain, "UNKNOWN", engine)
            val verdict = events.next().verdict
            assertEquals(PathStatus.FOUND, verdict.path.status)
            assertEquals(ChainSource.PLATFORM, verdict.path.source)
            assertTrue("${verdict.firedRules}", PolicyRule.MTC_UNCHECKED in verdict.firedRules)
            assertTrue("${verdict.firedRules}", PolicyRule.PARSE_FAILED !in verdict.firedRules)
        } else {
            assertThrows(CertificateException::class.java) { manager.checkServerTrusted(chain, "UNKNOWN", engine) }
            assertEquals("nothing was evaluated", 0L, revokt.counters().evaluations)
        }
    }

    private companion object {
        const val HOST = "d.example"
        const val PORT = 443
    }
}
