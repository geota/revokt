// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.DistrustCondition
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.PathStatus
import dev.revokt.PlatformTrust
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SystemAnchors
import dev.revokt.Verdict
import dev.revokt.testing.FakeRevokt
import org.junit.jupiter.api.Timeout
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Spec §4.1 "On a path" over the JDK's own `PKIX` trust manager and real SunJSSE handshakes: a condition on P-256
 * issuers holds whatever the server presents beside its real chain, and only for the origin of the root it names.
 */
@Timeout(value = 300, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ConditionEvidenceTest : EvidenceFixtures() {
    private val rsaRoot = ca("RSA Root", null, keys = rsaKeys())

    /** [root]'s and this CA's keys are P-256; the CA below has an RSA key, so nothing but its path says P-256. */
    private val weak = ca("P-256 CA", root)
    private val issuing = ca("Issuing CA", weak, keys = rsaKeys())
    private val platform = platform(root, rsaRoot)
    private val chain = listOf(leaf(issuing), issuing.certificate, weak.certificate)

    /** P-256 issuers, under a root the platform ships or one that was added, by [position]. */
    private fun p256(position: String): DistrustCondition =
        DistrustCondition.parse(
            """{"conditionFormat":1,"facts":1,"expression":"P-256",""" +
                """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},"distrusts":"${mapOf(
                    "ISSUER_SYSTEM" to "10",
                    "ISSUER_ADDED" to "20",
                ).getValue(position)}"}""",
        )

    /** A platform that ships [roots], or with null cannot say which it ships, and counts how often it is asked. */
    private class Ships(
        @Volatile var roots: List<X509Certificate>?,
    ) : PlatformTrust by JvmPlatformTrust() {
        var reads = 0

        override fun systemAnchors(): SystemAnchors? = roots?.let { SystemAnchors.of(it, true) }.also { reads++ }
    }

    private fun policy(condition: DistrustCondition?): RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(emptySet())
            .distrustWhen(condition)
            .build()

    private fun started(
        condition: DistrustCondition?,
        ships: List<X509Certificate>?,
        trust: Ships = Ships(ships),
    ): Revokt =
        FakeRevokt
            .builder()
            .platformTrust(trust)
            .policy(policy(condition))
            .build()
            .also { it.start() }

    @Test
    fun `the shipped roots are read at start only for a condition, and one set later takes no root for an added one`() {
        val given = Ships(listOf(root.certificate))
        started(p256("ISSUER_SYSTEM"), null, given).use { assertEquals(1, given.reads, "at start") }
        val trust = Ships(listOf(root.certificate))
        started(null, null, trust).use { revokt ->
            assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform))
            assertEquals(0, trust.reads)
            revokt.policy = policy(p256("ISSUER_ADDED"))
            assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform), "shipped")
            revokt.policy = policy(p256("ISSUER_SYSTEM"))
            assertEquals(setOf(Rule.DISTRUST_CONDITION), revokt.evaluate(chain, null, platform).firedRules)
        }
        started(null, listOf(rsaRoot.certificate)).use { revokt ->
            revokt.evaluate(chain, null, platform)
            for (position in listOf("ISSUER_ADDED", "ISSUER_SYSTEM")) {
                revokt.policy = policy(p256(position))
                assertEquals(
                    setOf(Rule.DISTRUST_CONDITION),
                    revokt.evaluate(chain, null, platform).firedRules,
                    position,
                )
            }
        }
    }

    @Test
    fun `a root the platform no longer ships, but the delegate still trusts, is never an added one`() {
        // An upgrade of the JDK in place drops the P-256 root from cacerts; the running delegate still trusts it.
        val system = p256("ISSUER_SYSTEM")
        val other = DistrustCondition.parse(system.toJson().replace("EC_P256", "EC_P384"))
        for (first in listOf(other, null)) {
            for (shadow in listOf(false, true)) assertStaysDistrusted(first, system, shadow)
        }
    }

    /** That [system], set after the platform dropped [root], still distrusts it, where the instance started with [first]. */
    private fun assertStaysDistrusted(
        first: DistrustCondition?,
        system: DistrustCondition,
        shadow: Boolean,
    ) {
        val at = "condition at start: ${first != null}, shadow: $shadow"
        val trust = Ships(listOf(root.certificate, rsaRoot.certificate))
        started(first, null, trust).use { revokt ->
            val manager = revokt.trustManager(platform)
            assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform), at)
            trust.roots = listOf(rsaRoot.certificate)
            if (shadow) revokt.shadowPolicy = policy(system) else revokt.policy = policy(system)
            assertEquals(setOf(Rule.DISTRUST_CONDITION), rules(revokt, manager, shadow), at)
            manager.refreshAnchors().get(10, TimeUnit.SECONDS)
            assertEquals(setOf(Rule.DISTRUST_CONDITION), rules(revokt, manager, shadow), "$at, after a refresh")
        }
    }

    @Test
    fun `after a first read that failed, no refresh takes a root for an added one, and an exemption lets it pass`() {
        val system = p256("ISSUER_SYSTEM")
        val trust = Ships(null)
        started(system, null, trust).use { revokt ->
            val manager = revokt.trustManager(platform)
            assertEquals(setOf(Rule.DISTRUST_CONDITION), revokt.evaluate(chain, null, platform).firedRules)
            trust.roots = listOf(rsaRoot.certificate)
            manager.refreshAnchors().get(10, TimeUnit.SECONDS)
            assertEquals(
                setOf(Rule.DISTRUST_CONDITION),
                revokt.evaluate(chain, null, platform).firedRules,
                "may be dropped",
            )
            val digest = MessageDigest.getInstance("SHA-256").digest(root.certificate.encoded)
            val own = Exemption.anchorCertIn(listOf(digest))
            revokt.policy = policy(system).newBuilder().exempt(Rule.DISTRUST_CONDITION, own).build()
            assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform))
        }
    }

    /** The rules that fire for [chain] under the policy, or that the [shadow] policy would reject by. */
    private fun rules(
        revokt: Revokt,
        manager: RevoktTrustManager,
        shadow: Boolean,
    ): Set<Rule> {
        if (!shadow) return revokt.evaluate(chain, null, platform).firedRules
        val before = revokt.counters().shadowWouldRejects
        manager.checkServerTrusted(chain.toTypedArray(), "UNKNOWN")
        return revokt
            .counters()
            .shadowWouldRejects
            .filter { (rule, n) -> n > before.getValue(rule) }
            .keys
    }

    @Test
    fun `a condition rejects a distrusted issuer whatever certificate out of date the server adds`() {
        val twin = ca(issuing.name, rsaRoot, keys = issuing.keys, days = EXPIRED).certificate
        val chains =
            mapOf(
                "as served" to chain,
                "before" to listOf(chain[0], twin) + chain.drop(1),
                "after" to chain + twin,
            )
        started(p256("ISSUER_SYSTEM"), listOf(root.certificate, rsaRoot.certificate)).use { revokt ->
            val guarded = listOf(revokt.sslContext(platform))
            for ((at, served) in chains) {
                assertTrue(accepts(platform, served), at)
                val v = assertIs<Verdict.Rejected>(revokt.evaluate(served, null, platform), at)
                assertEquals(setOf(Rule.DISTRUST_CONDITION), v.firedRules, at)
                val found = v.findings.filterIsInstance<Finding.DistrustedCertificate>()
                assertEquals(2, found.count { it.onReportedPath && it.isIssuer }, "$at: $found")
                assertRefused(guarded, Case(at, served, PathStatus.FOUND), platform)
            }
        }
    }

    @Test
    fun `a condition is satisfied by a second path in date`() {
        val cross = ca(issuing.name, rsaRoot, keys = issuing.keys).certificate
        started(p256("ISSUER_SYSTEM"), listOf(root.certificate, rsaRoot.certificate)).use { revokt ->
            for (served in listOf(chain + cross, listOf(chain[0], cross) + chain.drop(1))) {
                val v = assertIs<Verdict.Accepted>(revokt.evaluate(served, null, platform))
                assertContentEquals(sha256(rsaRoot.certificate.encoded), v.path.anchorCertSha256)
            }
        }
    }

    @Test
    fun `a condition reads where the root comes from, and an unknown origin is distrusted`() {
        for ((ships, system, added) in listOf(
            Triple(listOf(root.certificate), true, false),
            Triple(listOf(rsaRoot.certificate), false, true),
            Triple(null, true, true),
        )) {
            for ((position, rejects) in listOf("ISSUER_SYSTEM" to system, "ISSUER_ADDED" to added)) {
                started(p256(position), ships).use { revokt ->
                    val v = revokt.evaluate(chain, null, platform)
                    assertEquals(rejects, v is Verdict.Rejected, "$position, ${ships?.size}: ${v.firedRules}")
                }
            }
        }
    }
}
