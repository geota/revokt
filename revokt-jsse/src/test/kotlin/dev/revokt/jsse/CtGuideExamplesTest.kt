// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CtStatus
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.Exemption
import dev.revokt.Outcome
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.testing.FakeRevokt
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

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

    /** The three rules of Certificate Transparency and `NO_ISSUER`, without the two that say revokt could not check. */
    private val four =
        required
            .newBuilder()
            .rule(Rule.PARSE_FAILED, Outcome.ALLOW)
            .rule(Rule.ENGINE_ERROR, Outcome.ALLOW)
            .build()

    private fun Revokt.asks(chain: List<X509Certificate>): Verdict = evaluate(chain, "localhost")

    private fun Revokt.verified(
        path: List<ByteArray>,
        scts: ByteArray? = null,
    ): Verdict {
        val request =
            EvaluationRequest
                .Builder()
                .verifiedPath(path)
                .host("localhost")
                .tlsScts(scts)
        return evaluator.evaluate(request.build())
    }

    /** The server left its issuer out, so there is no path. */
    private fun Revokt.alone(leaf: X509Certificate): Verdict =
        evaluator.evaluate(EvaluationRequest.Builder().presented(listOf(leaf.encoded)).build())

    /** The verdict of an instance whose clock breaks once it runs. */
    private fun broken(policy: RevoktPolicy): Verdict {
        var works = true
        val failing =
            object : Clock {
                override fun now(): Instant = if (works) Clock.System.now() else error("no clock")
            }
        val revokt = running(platform, policy = policy) { clock = failing }
        works = false
        return revokt.asks(without).also { works = true }
    }

    /** A Merkle Tree Certificate under its CA, as a platform that verified it would name the path. */
    private fun merkle(): List<ByteArray> {
        val marked = Der.extension("1.3.6.1.5.5.7.1.38", Der.seq(), critical = true)
        val tree = ca("Merkle Tree CA", null, extra = listOf(marked))
        val proof = Signing("a proof", Der.seq(Der.oid("1.3.6.1.5.5.7.6.67")), "SHA256withECDSA")
        val names = Der.extension("2.5.29.17", Der.seq(Der.tlv(0x82, "localhost".encodeToByteArray())))
        val leaf = certificate("localhost", leafKeys, Der.name(tree.name), tree.keys, listOf(names), proof)
        return listOf(leaf.encoded, tree.certificate.encoded)
    }

    /** What each row of the guide's table names, asked under a policy. */
    private val found: Map<String, (RevoktPolicy) -> Verdict> =
        mapOf(
            "enough good SCTs in the certificate" to { running(platform, policy = it).asks(enough) },
            "too few, or none" to { running(platform, policy = it).asks(without) },
            "no list of logs, or one 70 days old" to { running(platform, listed = false, policy = it).asks(enough) },
            "no path to a root" to { running(platform, policy = it).alone(bare) },
            "a certificate revokt cannot read" to { policy ->
                running(platform, policy = policy).verified(listOf(Der.seq(), root.certificate.encoded))
            },
            "an error inside revokt" to ::broken,
            "a private root that was added" to { running(platform, policy = it).asks(private) },
            "the first download of the list has not ended" to { policy ->
                awaitingTheList(platform, policy) { it.asks(without) }
            },
            "a Merkle Tree Certificate" to { running(platform, policy = it).verified(merkle()) },
        )

    @Test
    fun `every block of the guide is tested Kotlin`() {
        val names = setOf("require", "watch", "why", "private", "host", "joined", "ask", "offline")
        assertEquals(names, CtGuide.snippets.keys)
        assertEquals(List(names.size) { "kotlin" }, CtGuide.blocks.map { it.language })
        for ((name, both) in CtGuide.snippets) assertEquals(both.second, both.first, name)
    }

    @Test
    fun `each row of the guide's table is what these rules do under each policy`() {
        val rows =
            CtGuide.lines
                .filter { it.startsWith("| ") }
                .map { row -> row.trim('|').split("|").map { it.trim(' ', '`') } }
        assertEquals(listOf("What revokt finds", "Rule", "DEFAULT", "This page", "STRICT"), rows.first())
        assertEquals(found.keys, rows.drop(1).map { it[0] }.toSet())
        for (row in rows.drop(1)) {
            val (name, named) = row
            val rule = Rule.entries.find { it.name == named }
            assertEquals(rule == null, named == "none", name)
            val policies = listOf(RevoktPolicy.DEFAULT, required, RevoktPolicy.STRICT)
            for ((policy, says) in policies.zip(row.drop(2))) {
                val verdict = found.getValue(name)(policy)
                val fired = verdict.firedRules intersect NAMED
                assertEquals(setOfNotNull(rule), fired, name)
                assertEquals(says, if (fired.any { policy.outcome(it) == Outcome.REJECT }) "refused" else "works", name)
                // STRICT has other rules, and any of them can refuse a server too.
                if (policy != RevoktPolicy.STRICT || says == "refused") {
                    assertEquals(says == "refused", verdict is Verdict.Rejected, "$name: ${verdict.firedRules}")
                }
            }
        }
        val old = running(platform, listed = false, policy = required).also { it.publishLogs(70 * DAY_MILLIS) }
        assertEquals(setOf(Rule.CT_LIST_UNUSABLE), old.asks(enough).firedRules intersect NAMED)
        val strict = running(platform, policy = RevoktPolicy.STRICT)
        assertIs<Verdict.Rejected>(strict.asks(private), "a private root needs more exemptions under STRICT")
    }

    @Test
    fun `where revokt could not check, only PARSE_FAILED and ENGINE_ERROR refuse`() {
        // A subject key identifier that is no OCTET STRING: Mozilla's producer reads no such certificate.
        val odd = leaf(issuing, Der.extension("2.5.29.14", Der.NULL))
        val noPath = running(platform, policy = four).alone(odd)
        assertEquals(PathStatus.PARSE_FAILED to PathReason.PRODUCER_UNKEYABLE, noPath.path.status to noPath.path.reason)
        val cases =
            mapOf<Rule, List<(RevoktPolicy) -> Verdict>>(
                Rule.PARSE_FAILED to
                    listOf(
                        { running(platform, policy = it).alone(odd) },
                        found.getValue("a certificate revokt cannot read"),
                    ),
                Rule.ENGINE_ERROR to listOf(::broken),
            )
        for ((rule, asked) in cases) {
            for (ask in asked) {
                val open = assertIs<Verdict.Accepted>(ask(four), "$rule")
                assertNull(ctStatus(open), "$rule")
                assertEquals(rule, assertIs<Verdict.Rejected>(ask(required)).rejectingRule)
            }
        }
    }

    @Test
    fun `requiring CT keeps the exemptions a policy has`() {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exempt(Rule.NO_ISSUER, Exemption { true })
                .build()
                .requiringCt()
        assertIs<Verdict.Accepted>(running(platform, policy = policy).alone(bare))
    }

    @Test
    fun `watching refuses nothing, counts and says why`() {
        val revokt = running(platform) { watchCt() }
        val answers = listOf(enough, private, without).map { ctStatus(assertIs<Verdict.Accepted>(revokt.asks(it))) }
        assertEquals(listOf(CtStatus.MET, null, CtStatus.TLS_SCTS_NOT_OBSERVED), answers)
        assertEquals(1, revokt.counters().shadowWouldRejects[Rule.CT_UNVERIFIED])
    }

    @Test
    fun `a refused connection names the rule`() {
        val context = running(platform, policy = required).sslContext()
        serving(enough) { port -> assertNull(connect(context, port)) }
        serving(without) { port ->
            val refused = assertIs<Verdict.Rejected>(verdictOf(assertNotNull(connect(context, port))))
            assertEquals(Rule.CT_UNVERIFIED, refused.rejectingRule)
        }
    }

    @Test
    fun `an exempt root works where revokt cannot tell that it was added, whichever of the three rules fires`() {
        // The platform says it ships the private root alone: then that one is judged.
        val path = (private + privateRoot.certificate).map { it.encoded }
        val fires =
            mapOf<Rule, (RevoktPolicy) -> Verdict>(
                Rule.CT_NOT_MET to { running(platform, privateRoot, policy = it).verified(path, ByteArray(0)) },
                Rule.CT_UNVERIFIED to { running(platform, privateRoot, policy = it).asks(private) },
                Rule.CT_LIST_UNUSABLE to { running(platform, privateRoot, listed = false, policy = it).asks(private) },
            )
        val joined = ctExcept(privateRoot.certificate, listOf("other.example"))
        for ((rule, ask) in fires) {
            assertEquals(rule, assertIs<Verdict.Rejected>(ask(required)).rejectingRule)
            for (policy in listOf(ctExceptUnder(privateRoot.certificate), joined)) {
                assertTrue(rule in assertIs<Verdict.Accepted>(ask(policy), "$rule").firedRules)
            }
        }
        for (listed in listOf(true, false)) {
            val policy = ctExceptUnder(privateRoot.certificate)
            assertIs<Verdict.Rejected>(running(platform, root, listed, policy).asks(without))
        }
        val warned =
            running(platform, policy = joined).validate(Enforcement.ENFORCE).filter {
                it.rule ==
                    Rule.CT_NOT_MET
            }
        assertEquals(listOf(DiagnosticCode.EXEMPTION_ON_EVIDENCE_RULE), warned.map { it.code })
    }

    @Test
    fun `an exempt host works alone and beside an exempt root, and no other host does`() {
        val policies =
            listOf(ctExceptFor(listOf("api.example.com")), ctExcept(privateRoot.certificate, listOf("api.example.com")))
        for (policy in policies) {
            val revokt = running(platform, policy = policy)
            assertIs<Verdict.Accepted>(revokt.evaluate(without, "api.example.com"))
            assertIs<Verdict.Rejected>(revokt.evaluate(without, "other.example"))
            assertIs<Verdict.Rejected>(revokt.evaluate(without, null), "a client that names no host, as Ktor's CIO")
            val unlisted = running(platform, listed = false, policy = policy)
            assertIs<Verdict.Rejected>(unlisted.evaluate(without, "api.example.com"), "the other rules stay")
        }
    }

    @Test
    fun `an app with a TLS stack of its own asks with the SCTs it saw`() {
        val revokt = running(platform, policy = required)
        val path = without + root.certificate
        assertTrue(mayConnect(revokt, path, "localhost", tlsList(bare)))
        assertFalse(mayConnect(revokt, path, "localhost", ByteArray(0)))
        assertFalse(mayConnect(revokt, path, "localhost", null))
        for (scts in listOf(null, ByteArray(0))) {
            assertTrue(mayConnect(revokt, enough + root.certificate, "localhost", scts), "embedded")
        }
    }

    @Test
    fun `that app's answer is the policy's, and only MET is proof of CT`() {
        val path = without + root.certificate
        val der = path.map { it.encoded }

        fun asked(revokt: Revokt) =
            mayConnect(revokt, path, "localhost", ByteArray(0)) to ctStatus(revokt.verified(der, ByteArray(0)))
        assertEquals(false to CtStatus.NOT_MET, asked(running(platform, policy = required)))
        assertEquals(true to CtStatus.NOT_MET, asked(running(platform)), "DEFAULT")
        assertEquals(true to null, awaitingTheList(platform, required, ::asked), "pending")
        val revokt =
            FakeRevokt
                .builder()
                .platformTrust(Shipping(listOf(root.certificate)))
                .policy(required.newBuilder().requiredDatasets(emptySet()).build())
                .build()
        try {
            revokt.start()
            assertEquals(true to null, asked(revokt), "no source")
            assertTrue(revokt.validate(Enforcement.ENFORCE).any { it.code == DiagnosticCode.CT_REJECTS_WITHOUT_LIST })
        } finally {
            revokt.close()
        }
    }

    @Test
    fun `without a list a public server is refused, unless that rule allows`() {
        assertIs<Verdict.Rejected>(running(platform, listed = false, policy = required).asks(enough))
        val offline = running(platform, listed = false, policy = ctOnceThereIsAList())
        assertIs<Verdict.Accepted>(offline.asks(enough))
        offline.publishLogs()
        assertIs<Verdict.Accepted>(offline.asks(enough))
        assertIs<Verdict.Rejected>(offline.asks(without))
    }

    private companion object {
        /** The rules that the guide's table names, and `CT_NOT_MET`, which no trust manager gives. */
        val NAMED =
            setOf(
                Rule.CT_NOT_MET,
                Rule.CT_UNVERIFIED,
                Rule.CT_LIST_UNUSABLE,
                Rule.NO_ISSUER,
                Rule.PARSE_FAILED,
                Rule.ENGINE_ERROR,
                Rule.MTC_UNCHECKED,
            )
    }
}
