// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.CtStatus
import dev.revokt.EvaluationRequest
import dev.revokt.Exemption
import dev.revokt.Outcome
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.or
import org.junit.jupiter.api.Timeout
import java.security.MessageDigest
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** docs/guide/certificate-transparency.md does what it says: its Kotlin is compared with the page and run on real chains. */
@Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class CtGuideExamplesTest : CtFixtures() {
    private val privateRoot = ca("Private Root", null)
    private val issuing = ca("Issuing CA", root)
    private val privateCa = ca("Private CA", privateRoot)
    private val platform = platform(root, privateRoot)

    private val bare = leaf(issuing)
    private val without = listOf(bare, issuing.certificate)
    private val enough = listOf(withScts(bare, issuing), issuing.certificate)
    private val private = listOf(leaf(privateCa), privateCa.certificate)

    private val required = RevoktPolicy.DEFAULT.requiringCt()

    private fun Revokt.asks(chain: List<X509Certificate>): Verdict = evaluate(chain, "localhost")

    @Test
    fun `every block of the guide is tested Kotlin`() {
        assertEquals(setOf("kotlin"), CtGuide.blocks.map { it.language }.toSet())
        assertEquals(setOf("require", "watch", "why", "private", "host", "ask", "offline"), CtGuide.snippets.keys)
        for ((name, both) in CtGuide.snippets) assertEquals(both.second, both.first, name)
    }

    @Test
    fun `each row of the guide's table is what a policy that requires CT and the presets do`() {
        val found =
            mapOf(
                "enough good SCTs in the certificate" to running(platform, policy = required).asks(enough),
                "too few, or none" to running(platform, policy = required).asks(without),
                "no list of logs, or one 70 days old" to
                    running(platform, listed = false, policy = required).asks(enough),
                "a private CA that was added to the device or the app" to
                    running(platform, policy = required).asks(private),
            )
        val old = running(platform, listed = false, policy = required).also { it.publishLogs(70 * DAY_MILLIS) }
        assertEquals(setOf(Rule.CT_LIST_UNUSABLE), old.asks(enough).rules intersect CT_RULES)
        val rows =
            CtGuide.lines
                .filter { it.startsWith("| ") }
                .map { row -> row.trim('|').split("|").map { it.trim(' ', '`') } }
                .drop(1)
        assertEquals(found.keys + "no path to a root", rows.map { it[0] }.toSet())
        for (row in rows) {
            val (name, named, default) = row
            val strict = row[3]
            val rule = Rule.entries.find { it.name == named }
            assertEquals(rule == null, named == "none", name)
            found[name]?.let { verdict ->
                assertEquals(setOfNotNull(rule), verdict.rules intersect CT_RULES, name)
                assertEquals(strict, if (verdict is Verdict.Rejected) "refused" else "works", name)
            }
            for ((policy, says) in listOf(RevoktPolicy.DEFAULT to default, RevoktPolicy.STRICT to strict)) {
                val refuses = rule != null && policy.outcome(rule) == Outcome.REJECT
                assertEquals(says == "refused", refuses, name)
            }
        }
        // The server left its issuer out, so there is no path.
        val alone = EvaluationRequest.Builder().presented(listOf(bare.encoded)).build()
        val noPath = running(platform, policy = required).evaluator.evaluate(alone)
        assertEquals(Rule.NO_ISSUER, assertIs<Verdict.Rejected>(noPath).rule)
        assertEquals(emptySet(), noPath.rules intersect CT_RULES)
        val default = running(platform)
        for (chain in listOf(enough, without, private)) assertIs<Verdict.Accepted>(default.asks(chain))
    }

    @Test
    fun `watching refuses nothing, counts and says why`() {
        val revokt = running(platform) { watchCt() }
        val answers = listOf(enough, private, without).map { ctStatus(assertIs<Verdict.Accepted>(revokt.asks(it))) }
        assertEquals(listOf(CtStatus.MET, null, CtStatus.TLS_SCTS_NOT_OBSERVED), answers)
        assertEquals(1, revokt.status().shadowWouldRejects[Rule.CT_UNVERIFIED])
    }

    @Test
    fun `a refused connection names the rule`() {
        val context = running(platform, policy = required).sslContext()
        serving(enough) { port -> assertNull(connect(context, port)) }
        serving(without) { port ->
            val failure = assertNotNull(connect(context, port))
            val causes = generateSequence<Throwable>(failure) { it.cause }
            val refused = causes.filterIsInstance<RevoktCertificateException>().first()
            assertEquals(Rule.CT_UNVERIFIED, refused.verdict?.rule)
        }
    }

    @Test
    fun `an exempt root works where revokt cannot tell that it was added`() {
        // The platform says it ships the private root alone: then that one is judged.
        for (listed in listOf(true, false)) {
            val policy = required.withoutCtUnder(privateRoot.certificate)
            assertIs<Verdict.Rejected>(running(platform, privateRoot, listed, required).asks(private))
            assertIs<Verdict.Accepted>(running(platform, privateRoot, listed, policy).asks(private))
            assertIs<Verdict.Rejected>(running(platform, root, listed, policy).asks(without))
        }
    }

    @Test
    fun `an exempt host works, and joined with an exempt root both do`() {
        val policy = required.withoutCtFor(listOf("localhost"))
        val revokt = running(platform, policy = policy)
        assertIs<Verdict.Accepted>(revokt.asks(without))
        assertIs<Verdict.Rejected>(revokt.evaluate(without, "other.example"))
        val sha256 = MessageDigest.getInstance("SHA-256").digest(privateRoot.certificate.encoded)
        val both = Exemption.hostIn(listOf("other.example")) or Exemption.anchorIn(listOf(sha256))
        val joined = required.newBuilder().exempt(Rule.CT_UNVERIFIED, both).build()
        assertIs<Verdict.Accepted>(running(platform, privateRoot, policy = joined).asks(private))
    }

    @Test
    fun `an app with a TLS stack of its own asks with the SCTs it saw`() {
        val revokt = running(platform, policy = required)
        val path = without + root.certificate
        assertTrue(mayConnect(revokt, path, "localhost", tlsList(bare)))
        assertFalse(mayConnect(revokt, path, "localhost", ByteArray(0)))
        assertFalse(mayConnect(revokt, path, "localhost", null))
        assertTrue(mayConnect(revokt, enough + root.certificate, "localhost", null))
    }

    @Test
    fun `without a list a public server is refused, unless that rule allows`() {
        assertIs<Verdict.Rejected>(running(platform, listed = false, policy = required).asks(enough))
        val offline = running(platform, listed = false, policy = required.allowingNoCtList())
        assertIs<Verdict.Accepted>(offline.asks(enough))
        offline.publishLogs()
        assertIs<Verdict.Accepted>(offline.asks(enough))
        assertIs<Verdict.Rejected>(offline.asks(without))
    }

    private companion object {
        val CT_RULES = setOf(Rule.CT, Rule.CT_UNVERIFIED, Rule.CT_LIST_UNUSABLE)
    }
}
