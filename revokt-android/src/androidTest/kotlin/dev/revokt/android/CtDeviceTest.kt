// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import android.os.Build
import android.util.Log
import dev.revokt.ChainSource
import dev.revokt.CtStatus
import dev.revokt.EvaluationRequest
import dev.revokt.Finding
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Verdict
import dev.revokt.android.DevicePki.BASE
import dev.revokt.android.DevicePki.OWN
import dev.revokt.android.DevicePki.baseCa
import dev.revokt.android.DevicePki.ownCa
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import dev.revokt.Rule as PolicyRule

/**
 * Certificate Transparency over the path the image's platform names (spec §5.7; android.md "Certificate
 * Transparency"), with logs minted on the device. [ownCa] is trusted by [OWN]'s `<domain-config>` alone, so its origin is
 * unknown and CT judges it as it does a root the system ships, which signs no test certificate. [baseCa] is an added one.
 * A handshake here is the trust manager's call with an engine: no server sends anything.
 */
class CtDeviceTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    private val opened = ArrayList<AutoCloseable>()

    @After
    fun closeAll() = opened.asReversed().forEach { it.close() }

    private val logs = DeviceCtLogs()
    private val ca = DevicePki.intermediate("revokt device CT CA", ownCa)
    private val without = DevicePki.leaf(ca, dns = listOf(OWN)).array
    private val embedded = DevicePki.leaf(ca, dns = listOf(OWN), scts = logs.embedded(ca)).array

    /** A started instance whose first sync has failed, with the log list when [listed]. */
    private fun revokt(listed: Boolean = true): Revokt {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .build()
        val revokt =
            deviceBuilder()
                .policy(policy)
                .build()
                .also { opened += AutoCloseable(it::close) }
        revokt.start()
        revokt.syncBlocking()
        if (listed) logs.publishOn(revokt)
        return revokt
    }

    /** The verdict of a handshake of revokt's trust manager with a server at [host] that presents [chain]. */
    private fun Revokt.verdict(
        chain: Array<X509Certificate>,
        host: String = OWN,
    ): Verdict =
        Events(this).use { events ->
            val engine = SSLContext.getDefault().createSSLEngine(host, 443).apply { useClientMode = true }
            trustManager(CtGapDelegate(DevicePki.appTrustManager(), emptySet()))
                .checkServerTrusted(chain, "ECDHE_ECDSA", engine)
            events.next().verdict.also { assertEquals(ChainSource.PLATFORM, it.path.source) }
        }

    /** [verdict] accepts a path found to [anchor], and holds CT's one finding, [status], or none for null. */
    private fun assertCt(
        status: CtStatus?,
        rule: PolicyRule?,
        verdict: Verdict,
        anchor: X509Certificate = ownCa.certificate,
    ) {
        assertTrue("$verdict", verdict is Verdict.Accepted)
        assertEquals(PathStatus.FOUND, verdict.path.status)
        val sha256 = MessageDigest.getInstance("SHA-256").digest(anchor.encoded)
        assertArrayEquals("the anchor", sha256, verdict.path.anchorCertSha256)
        assertTrue("${verdict.findings}", verdict.findings.none { it is Finding.EngineError })
        assertEquals(listOfNotNull(status), verdict.findings.filterIsInstance<Finding.Ct>().map { it.status })
        val expected = setOfNotNull(rule)
        assertEquals(expected, verdict.firedRules.filter { it in CT_RULES || it == PolicyRule.ENGINE_ERROR }.toSet())
    }

    @Test
    fun aDomainConfigsRootIsJudgedOverThePlatformsPath() {
        val revokt = revokt()
        assertCt(CtStatus.MET, null, revokt.verdict(embedded))
        assertCt(CtStatus.TLS_SCTS_NOT_OBSERVED, PolicyRule.CT_UNVERIFIED, revokt.verdict(without))
        assertCt(CtStatus.LIST_UNUSABLE, PolicyRule.CT_LIST_UNUSABLE, revokt(listed = false).verdict(embedded))
        Log.i(DEVICE_TAG, "API ${Build.VERSION.SDK_INT}: CT is judged over the platform's path")
    }

    @Test
    fun anAddedRootIsNotJudgedWhereAnotherRootIs() {
        val chain = DevicePki.leaf(baseCa, dns = listOf(BASE)).array
        val judged =
            mapOf(
                revokt() to (CtStatus.TLS_SCTS_NOT_OBSERVED to PolicyRule.CT_UNVERIFIED),
                revokt(listed = false) to (CtStatus.LIST_UNUSABLE to PolicyRule.CT_LIST_UNUSABLE),
            )
        for ((revokt, answer) in judged) {
            assertCt(answer.first, answer.second, revokt.verdict(without))
            assertCt(null, null, revokt.verdict(chain, BASE), baseCa.certificate)
        }
    }

    @Test
    fun aCallerWithTheTlsExtensionsSctsAsksTheEvaluatorWithThePlatformsPath() {
        val revokt = revokt()
        val path =
            checkNotNull(AndroidPlatformTrust().verifiedChain(DevicePki.appTrustManager(), without, OWN)) {
                "the platform names its path"
            }

        fun asked(scts: ByteArray?): Verdict =
            revokt.evaluator.evaluate(
                EvaluationRequest
                    .Builder()
                    .verifiedPath(path.map { it.encoded })
                    .host(OWN)
                    .tlsScts(scts)
                    .build(),
            )
        assertCt(CtStatus.MET, null, asked(logs.tls(without[0])))
        assertCt(CtStatus.NOT_MET, PolicyRule.CT_NOT_MET, asked(ByteArray(0)))
        assertCt(CtStatus.TLS_SCTS_NOT_OBSERVED, PolicyRule.CT_UNVERIFIED, asked(null))
    }

    private companion object {
        val CT_RULES = setOf(PolicyRule.CT_NOT_MET, PolicyRule.CT_UNVERIFIED, PolicyRule.CT_LIST_UNUSABLE)
    }
}
