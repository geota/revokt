// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import android.os.Build
import android.util.Log
import dev.revokt.DistrustCondition
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Verdict
import dev.revokt.android.DevicePki.BASE
import dev.revokt.android.DevicePki.OWN
import dev.revokt.android.DevicePki.baseCa
import dev.revokt.android.DevicePki.ownCa
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * What the image's Conscrypt answers when revokt passes it the certificates of a path it found (spec §4.1 "On Android",
 * android.md "Another path"): the same path, for a host whose anchors hold it, and nothing usable for one whose do not.
 */
class AlternativePathDeviceTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    private val opened = ArrayList<AutoCloseable>()

    @After
    fun closeAll() = opened.asReversed().forEach { it.close() }

    private val trust = AndroidPlatformTrust()

    /** One CA, its key P-384, certified by a P-256 root and by a P-384 one. */
    private val weak = DevicePki.root("revokt device P-256 root")
    private val strong = DevicePki.root("revokt device P-384 root", "secp384r1")
    private val ca = DevicePki.intermediate("revokt device cross-signed CA", weak, "secp384r1")
    private val cross = DevicePki.cross(ca, strong)
    private val leaf = DevicePki.leaf(ca, dns = listOf(BASE)).certificate
    private val both: X509TrustManager = DevicePki.trustManagerOver(weak.certificate, strong.certificate)

    private val throughWeak = listOf(leaf, ca.certificate, weak.certificate)
    private val throughStrong = listOf(leaf, cross, strong.certificate)

    @Test
    fun conscryptAnswersWithThePathItWasGiven() {
        for (path in listOf(throughWeak, throughStrong)) {
            // Twice, and each after the other: Conscrypt remembers the intermediates and roots of an earlier call.
            repeat(2) { assertEquals(path, trust.verifiedChain(both, path.toTypedArray(), BASE)) }
        }
        assertEquals(throughWeak, trust.verifiedChain(both, throughWeak.toTypedArray(), BASE))
        Log.i(DEVICE_TAG, "API ${Build.VERSION.SDK_INT}: Conscrypt answers another path with the same path")
    }

    @Test
    fun aHostsOwnAnchorsHoldForThePathToo() {
        val app = DevicePki.appTrustManager()
        val shared = DevicePki.intermediate("revokt device shared CA", baseCa)
        val underOwn = DevicePki.cross(shared, ownCa)
        val end = DevicePki.leaf(shared, dns = listOf(BASE, OWN)).certificate
        val basePath = listOf(end, shared.certificate, baseCa.certificate)
        val ownPath = listOf(end, underOwn, ownCa.certificate)
        assertEquals(basePath, trust.verifiedChain(app, basePath.toTypedArray(), BASE))
        assertEquals(ownPath, trust.verifiedChain(app, ownPath.toTypedArray(), OWN))
        for ((path, host) in listOf(ownPath to BASE, basePath to OWN)) {
            val answer =
                try {
                    trust.verifiedChain(app, path.toTypedArray(), host)
                } catch (_: CertificateException) {
                    null
                }
            // Conscrypt may complete the chain through a certificate it remembers, which is another path.
            assertNotEquals("at $host", path, answer)
        }
        // A path with a certificate this app has never validated has nothing to be completed by.
        val stranger = DevicePki.root("revokt device stranger")
        val unknown = DevicePki.leaf(stranger, dns = listOf(BASE)).array
        assertThrows(CertificateException::class.java) { trust.verifiedChain(app, unknown, BASE) }
    }

    @Test
    fun aConditionIsLiftedByAPathToAnotherRootTheDelegateTrusts() {
        val condition =
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"P-256 issuers",""" +
                    """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true]},"distrusts":"4"}""",
            )
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .distrustWhen(condition)
                .build()

        fun verdict(
            delegate: X509TrustManager,
            vararg chain: X509Certificate,
        ): Verdict {
            val revokt: Revokt = deviceBuilder().policy(policy).build().also { opened += AutoCloseable(it::close) }
            revokt.start()
            val events = Events(revokt).also { opened += it }
            val engine = SSLContext.getDefault().createSSLEngine(BASE, 443).apply { useClientMode = true }
            revokt
                .trustManager(
                    CtGapDelegate(delegate, emptySet()),
                ).checkServerTrusted(arrayOf(*chain), "ECDHE_ECDSA", engine)
            return events.next().verdict
        }
        val accepted = verdict(both, leaf, ca.certificate, cross)
        assertEquals("${accepted.path}", emptySet<Any>(), accepted.firedRules)
        Log.i(DEVICE_TAG, "API ${Build.VERSION.SDK_INT}: the cross-signed chain is ${accepted.path.source}")
        val alone = DevicePki.trustManagerOver(weak.certificate)
        assertEquals(setOf(dev.revokt.Rule.DISTRUST_CONDITION), verdict(alone, leaf, ca.certificate, cross).firedRules)
    }
}
