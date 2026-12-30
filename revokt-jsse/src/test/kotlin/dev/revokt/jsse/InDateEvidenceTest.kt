// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.jsse

import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * onecrl.md §4 "In date" (B181) over the JDK's own `PKIX` trust manager and real SunJSSE handshakes: the server presents
 * its real chain, through a listed CA, and a certificate for the same issuer that is out of date and not listed. The
 * platform takes the real chain, and each of the three L1/L2 datasets rejects it.
 */
@Timeout(value = 300, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class InDateEvidenceTest : EvidenceFixtures() {
    private val other = ca("Other Root", null)
    private val listed = ca("Listed CA", root)
    private val issuing = ca("Issuing CA", listed)
    private val platform = platform(root, other)
    private val rules = listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)

    /** [ca]'s name and key again, valid on [days], under a root that is not listed. */
    private fun twin(
        ca: Ca,
        days: LongRange,
    ): X509Certificate = ca(ca.name, other, keys = ca.keys, days = days).certificate

    /** [issuing]'s chain with [spare] ahead of the real path, where the first walk takes it, and after it. */
    private fun chains(spare: X509Certificate): Map<String, List<X509Certificate>> {
        val leaf = leaf(issuing)
        return mapOf(
            "first walk" to listOf(leaf, spare, issuing.certificate, listed.certificate),
            "re-walk" to listOf(leaf, issuing.certificate, listed.certificate, spare),
        )
    }

    private val stale =
        listOf(EXPIRED, FUTURE).flatMap { days ->
            chains(twin(issuing, days)).map { (at, chain) -> "$at, $days" to chain }
        }

    /** The leaf under a self-issued CA past a pathLenConstraint: the JDK takes it, and the walker only by the twin. */
    private val standIn: List<X509Certificate> by lazy {
        val zero = ca("Listed CA Zero", root, pathLen = 0)
        val self = ca(zero.name, zero)
        listOf(leaf(self), self.certificate, twin(zero, EXPIRED), zero.certificate)
    }

    @Test
    fun `each dataset rejects a listed CA beside a certificate out of date that is not listed`() {
        for (rule in rules) {
            started(rule, listed.certificate).use { revokt ->
                for ((at, chain) in stale) {
                    assertTrue(accepts(platform, chain), at)
                    val v = assertIs<Verdict.Rejected>(revokt.evaluate(chain, null, platform), "$rule, $at")
                    assertEquals(setOf(rule), v.firedRules, at)
                    assertContentEquals(sha256(root.certificate.encoded), v.path.anchorCertSha256, at)
                }
                // In date it is a second path the platform could take, and clean.
                for ((at, chain) in chains(twin(issuing, CURRENT))) {
                    assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform), "$rule, $at")
                }
            }
        }
    }

    @Test
    fun `a TLS handshake over every such chain is refused, and the platform alone completes it`() {
        val instances = rules.map { started(it, listed.certificate) }
        try {
            val guarded = instances.map { it.sslContext(platform) }
            for ((at, chain) in stale) assertRefused(guarded, Case(at, chain, PathStatus.FOUND), platform)
        } finally {
            instances.forEach { it.close() }
        }
    }

    @Test
    fun `a listed CA the walker refuses is not hidden by a path out of date`() {
        for (rule in listOf(Rule.ONECRL, Rule.CRLSET)) {
            started(rule, standIn.last()).use { revokt ->
                assertEquals(
                    setOf(rule),
                    assertIs<Verdict.Rejected>(revokt.evaluate(standIn, null, platform)).firedRules,
                )
                assertRefused(listOf(revokt.sslContext(platform)), Case("$rule", standIn, PathStatus.FOUND), platform)
            }
        }
    }

    /** A listed root signs a CA certificate revokt cannot read, in a way its verifier refuses and the JDK does not. */
    @Test
    fun `a listed root behind a CA certificate revokt cannot read is not hidden by a path out of date`() {
        val sub = ca("Sub CA", other, days = EXPIRED)
        val signings = Signing.UNDER_EC.filter { "SHA-224" !in it.name }
        for (rule in rules) {
            started(rule, root.certificate).use { revokt ->
                for (signing in signings) {
                    val setTagged = Der.tlv(0x31, Der.oid("1.2.3.4"), Der.tlv(0x04, Der.NULL))
                    val unread = ca(sub.name, root, extra = listOf(setTagged), keys = sub.keys, signing = signing)
                    val chain = listOf(leaf(sub), sub.certificate, unread.certificate)
                    val at = "$rule, ${signing.name}"
                    assertTrue(accepts(platform, chain), at)
                    assertEquals(
                        setOf(rule),
                        assertIs<Verdict.Rejected>(revokt.evaluate(chain, null, platform), at).firedRules,
                    )
                    assertRefused(listOf(revokt.sslContext(platform)), Case(at, chain, PathStatus.FOUND), platform)
                }
            }
        }
    }

    @Test
    fun `with nothing listed every chain is accepted, whatever revokt's clock says`() {
        val honest = "honest" to listOf(leaf(issuing), issuing.certificate, listed.certificate)
        for (days in listOf(0L, -3650L, 3650L)) {
            started(null, clock = Clock.offset(Clock.systemUTC(), Duration.ofDays(days))).use { revokt ->
                for ((at, chain) in stale + ("stand-in" to standIn) + honest) {
                    val v = assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform), "$at, $days days")
                    assertEquals(PathStatus.FOUND, v.path.status, at)
                }
                serving(honest.second) { port -> assertNull(connect(revokt.sslContext(platform), port), "$days days") }
            }
        }
    }
}
