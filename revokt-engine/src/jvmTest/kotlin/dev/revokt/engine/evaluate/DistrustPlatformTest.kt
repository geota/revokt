// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.CtStatus
import dev.revokt.Dataset
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.ct.SctFixtures.Log
import dev.revokt.engine.ct.SctFixtures.Scripted
import dev.revokt.engine.ct.SctFixtures.Sig
import dev.revokt.engine.ct.SctFixtures.sct
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.bytesHash
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.SplitMix64
import dev.revokt.testing.SymOids
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §4.2 with a platform that names its paths (Android): a path it refuses or never named does not answer for a
 * dated root, and the last certificate of the path it names counts as the root only where revokt can place it.
 */
@Timeout(120)
class DistrustPlatformTest : NoPathFixtures() {
    private val cw = ConditionWorld()
    private val a = cw.root("A")
    private val b = cw.root("B")
    private val i = cw.ca("I", a)
    private val iB = cw.cross(i, b)
    private val end = cw.leaf(i)
    private val dated = layers().distrusting(a)
    private val unchecked = Rule.DISTRUST_AFTER_UNCHECKED

    private var asked = 0

    private fun refuse(): Nothing = throw CertificateException("not for this host")

    /** [presented] where the platform answers for it with [chain] and for any other path with [answer]. */
    @Suppress("LongParameterList") // One evaluation's inputs, most of them defaulted.
    private fun run(
        presented: List<FixtureCert>,
        host: String? = "h.test",
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        anchors: List<FixtureCert> = listOf(a, b),
        snapshot: GenerationSnapshot = dated,
        engine: StubEngine = StubEngine.always(CrliteQueryResult.NOT_REVOKED),
        logs: Scripted = Scripted(),
        chain: () -> List<ByteArray?>?,
        answer: (List<ByteArray>) -> List<ByteArray?>? = { refuse() },
    ): Evaluated {
        asked = 0
        val f = cw.fixture(presented, anchors)
        val paths = PlatformPaths { _, path -> if (path == null) chain() else answer(path.also { asked++ }) }
        return Run(f.presented, policy, snapshot, engine, host, verifier = logs) { now ->
            decideOver(f, stepFour = StepFour(host, paths))(now)
        }.evaluate(keepAnswers = true)
    }

    private fun Evaluated.rules(rejected: Boolean): Set<Rule> =
        if (rejected) assertIs<Verdict.Rejected>(verdict).firedRules else assertIs<Verdict.Accepted>(verdict).firedRules

    @Test
    fun `a dated path reported in place of a clean one fires the rules of its own hits`() {
        // The platform leaves the root out; the path to it that revokt finds is the one past its date.
        val exempting =
            RevoktPolicy.DEFAULT
                .distrusting(Conditions.P256_LEAF)
                .newBuilder()
                .exempt(Rule.DISTRUST_AFTER) { true }
                .build()
        for ((dataset, rule) in PATH_LAYER_RULES) {
            for (listed in listOf(a, i)) {
                val e =
                    run(
                        listOf(end, i),
                        policy = exempting,
                        snapshot = layers(dataset to listing(listed)).distrusting(a),
                        chain = { ders(end, i) },
                        answer = { it },
                    )
                val at = "$dataset lists ${listed.label}"
                assertEquals(setOf(rule, Rule.DISTRUST_AFTER), assertIs<Verdict.Rejected>(e.verdict, at).firedRules, at)
                assertEquals(rule, assertIs<Verdict.Rejected>(e.verdict).rejectingRule, at)
                assertEquals(a.bytesHash, e.detail().reportedPathSha256s.last(), at)
            }
        }
    }

    @Test
    fun `another path lifts the hit only when the platform verifies it for this host`() {
        val chain = { ders(end, i, a) }
        val refused = run(listOf(end, i, iB), chain = chain)
        assertEquals(setOf(Rule.DISTRUST_AFTER), refused.rules(rejected = true))
        assertEquals(hashes(end, i, a), refused.detail().reportedPathSha256s)
        assertEquals(1, asked)
        assertEquals(setOf(Rule.DISTRUST_AFTER), assertNotNull(refused.shadow(RevoktPolicy.STRICT.form)).firedRules)
        val accepted = run(listOf(end, i, iB), chain = chain) { it }
        assertEquals(emptySet(), accepted.rules(rejected = false))
        assertEquals(hashes(end, iB, b), accepted.detail().reportedPathSha256s)
        // A plain delegate names no path, so there is nobody to ask and the walker's path stands.
        assertEquals(emptySet(), run(listOf(end, i, iB), chain = { null }) { null }.rules(rejected = false))
    }

    @Test
    fun `a path the platform refused does not hide a dated path found beside it`() {
        // Step 4 failed; the walker finds an expired path, then a clean one the platform refuses, then A's.
        val old = cw.expired { cw.cross(i, b) }
        for (presented in listOf(listOf(end, old, iB, i), listOf(end, i, old, iB))) {
            val e = run(presented, chain = { refuse() })
            // The platform verified none of them, so the report stays with the first and the date is unchecked besides.
            assertEquals(setOf(Rule.DISTRUST_AFTER, unchecked), e.rules(rejected = true))
            assertEquals(hashes(end, presented[1], if (presented[1] === i) a else b), e.detail().reportedPathSha256s)
            assertEquals(2, asked)
        }
    }

    @Test
    fun `a first path the platform did not name is unchecked until it accepts it`() {
        val c = cw.root("C")
        val loose = cw.w.withOuterAlgorithm(cw.cross(i, c), LOOSE)
        val routes =
            mapOf<String, ((List<ByteArray>) -> List<ByteArray?>?, RevoktPolicy) -> Evaluated>(
                "step 4 failed" to { answer, p ->
                    run(listOf(end, iB), policy = p, chain = { refuse() }, answer = answer)
                },
                "no host" to { answer, p ->
                    run(listOf(end, iB), null, p, chain = { error("not called") }, answer = answer)
                },
                "not strict DER" to { answer, p ->
                    run(listOf(end, loose, iB), policy = p, chain = { ders(end, loose, c) }, answer = answer)
                },
            )
        for ((name, route) in routes) {
            assertEquals(setOf(unchecked), route({ refuse() }, RevoktPolicy.DEFAULT).rules(rejected = false), name)
            assertEquals(1, asked, name)
            assertEquals(setOf(unchecked), route({ refuse() }, RevoktPolicy.STRICT).rules(rejected = true), name)
            assertEquals(emptySet(), route({ it }, RevoktPolicy.STRICT).rules(rejected = false), name)
        }
        // The platform's own path is never asked about, nor is any without the dates.
        assertEquals(emptySet(), run(listOf(end, iB), chain = { ders(end, iB, b) }).rules(rejected = false))
        assertEquals(0, asked)
        assertEquals(
            emptySet(),
            run(listOf(end, iB), snapshot = layers(), chain = { refuse() }).rules(rejected = false),
        )
        assertEquals(0, asked)
    }

    @Test
    fun `the platform's own path, not strict DER, is held to its root's date beside a path it did not confirm`() {
        val loose = cw.w.withOuterAlgorithm(i, LOOSE)
        val oldB = cw.expired { cw.cross(i, b) }
        val chain = { ders(end, loose, a) }
        for (other in listOf(iB, oldB)) {
            for (presented in listOf(listOf(end, loose, other), listOf(end, other, loose))) {
                val e = run(presented, chain = chain)
                assertTrue(Rule.NOT_DER in e.rules(rejected = true))
                assertEquals(PathStatus.NOT_DER, e.verdict.path.status)
                assertTrue(Rule.NOT_DER in assertNotNull(e.shadow(RevoktPolicy.STRICT.form)).firedRules)
                val hit =
                    assertNotNull(
                        e.verdict.findings
                            .filterIsInstance<Finding.PathHit>()
                            .singleOrNull(),
                    )
                assertEquals(Rule.DISTRUST_AFTER to false, hit.rule to hit.onReportedPath)
                assertEquals(a.bytesHash, hit.certSha256.toByteString())
            }
        }
        // Another path the platform verifies is one it can use, and a root with no date is no hit.
        assertEquals(emptySet(), run(listOf(end, loose, iB), chain = chain) { it }.rules(rejected = false))
        val undated = layers().distrusting(cw.root("C"))
        val none = run(listOf(end, loose, iB), snapshot = undated, chain = chain)
        assertEquals(setOf(unchecked), none.rules(rejected = false))
        // Nor is a last certificate that revokt cannot place, or cannot read.
        for (named in listOf(ders(end, loose), ders(end, loose) + UNREADABLE)) {
            for (snapshot in listOf(dated, layers().distrusting(a, i))) {
                val e = run(listOf(end, loose, iB), snapshot = snapshot, chain = { named })
                assertEquals(setOf(unchecked), e.rules(rejected = false))
            }
        }
    }

    @Test
    fun `the platform's own path, not strict DER, is held to its root's date beside a listed path it accepts`() {
        val loose = cw.w.withOuterAlgorithm(i, LOOSE)
        val listed = layers(Dataset.ONECRL to listing(iB))
        val allowing =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.ONECRL, Outcome.ALLOW)
                .build()
        for ((snapshot, hidden) in listOf(listed.distrusting(a) to true, listed.distrusting(cw.root("C")) to false)) {
            val e =
                run(
                    listOf(end, loose, iB),
                    policy = allowing,
                    snapshot = snapshot,
                    chain = { ders(end, loose, a) },
                ) { it }
            assertEquals(setOf(Rule.ONECRL) + setOf(Rule.NOT_DER).filter { hidden }, e.rules(rejected = hidden))
            assertEquals(1, asked, "the platform was asked about the listed path")
            assertEquals(if (hidden) listOf(a.bytesHash to false) else emptyList(), e.pastDate())
        }
    }

    @Test
    fun `the platform's own path, not strict DER, is held to its root's date beside a dated path it refuses`() {
        val loose = cw.w.withOuterAlgorithm(i, LOOSE)
        val allowing =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.DISTRUST_AFTER, Outcome.ALLOW)
                .build()
        for (accepts in listOf(false, true)) {
            val e =
                run(
                    listOf(end, loose, iB),
                    policy = allowing,
                    snapshot = layers().distrusting(a, b),
                    chain = { ders(end, loose, a) },
                ) { path -> path.takeIf { accepts } ?: refuse() }
            assertEquals(1, asked)
            if (accepts) {
                // It verified a path past its date, which answers for the chain.
                assertEquals(setOf(Rule.DISTRUST_AFTER), e.rules(rejected = false))
                assertEquals(listOf(b.bytesHash to true), e.pastDate())
            } else {
                assertEquals(setOf(Rule.DISTRUST_AFTER, Rule.NOT_DER, unchecked), e.rules(rejected = true))
                assertEquals(2, e.pastDate().size)
                assertEquals(setOf(a.bytesHash to false, b.bytesHash to false), e.pastDate().toSet())
            }
        }
    }

    @Test
    fun `a dated root that both the refused path and the platform's own end at is one finding`() {
        val loose = cw.w.withOuterAlgorithm(i, LOOSE)
        val e = run(listOf(end, loose, cw.cross(i, a)), policy = lenient, chain = { ders(end, loose, a) })
        assertEquals(setOf(Rule.DISTRUST_AFTER, Rule.NOT_DER, unchecked), e.rules(rejected = false))
        assertEquals(listOf(a.bytesHash to false), e.pastDate())
    }

    /** A leaf of [i] with three SCTs in it, which a log's key verifies over the key of the issuer on the path. */
    private fun withScts(): FixtureCert {
        val scts = listOf(Log.A1, Log.A2, Log.B1).map { sct(it, Sig.VERIFIED, timestamp = NOW) }
        val list = TestSct.extension(TestDer.tlv(0x04, TestSct.list(*scts.toTypedArray())))
        return cw.w.cert("scts", cw.w.name("leaf.example"), i.subject, cw.w.leafKey(), i.key, extensions = listOf(list))
    }

    /** The CT log list beside no other data. */
    private val logList = CtFixtures.withLogs(CtFixtures.logs().copy(sourceTimestampMillis = NOW))

    /** 40 certificates out of date that lead from [i]'s name and key to an undated anchor, more than one search explores. */
    private fun decoys(to: FixtureCert): List<FixtureCert> =
        cw.expired {
            val fill = cw.ca("Fill", to)
            List(20) { n -> cw.w.cert("X_$n", i.subject, fill.subject, i.key, fill.key) } +
                List(20) { n -> cw.w.cert("F_$n", fill.subject, to.subject, fill.key, to.key) }
        }

    /** [RevoktPolicy.STRICT], but that it allows what the dates and a certificate that is not strict DER fire. */
    private val lenient =
        RevoktPolicy.STRICT
            .newBuilder()
            .rule(Rule.NOT_DER, Outcome.ALLOW)
            .rule(Rule.DISTRUST_AFTER, Outcome.ALLOW)
            .rule(unchecked, Outcome.ALLOW)
            .build()

    @Test
    fun `a spent budget stays beside the platform's own dated root`() {
        val c = cw.root("C")
        val loose = cw.w.withOuterAlgorithm(i, LOOSE)
        val old = cw.expired { cw.cross(i, c) }
        val end = withScts()
        val looseDecoys = decoys(c).map { cw.w.withOuterAlgorithm(it, LOOSE) }
        // Spent by the search among strict certificates, or only by the one with the others in.
        for (presented in listOf(
            listOf(end, loose, old, iB) + decoys(c),
            listOf(end, old) + looseDecoys + iB + loose,
        )) {
            for ((snapshot, dates) in listOf(
                logList.distrusting(a, b) to setOf(a.bytesHash to false, b.bytesHash to false),
                logList.distrusting(b) to setOf(b.bytesHash to false),
            )) {
                val logs = Scripted()
                val e =
                    run(
                        presented,
                        policy = lenient,
                        anchors = listOf(a, b, c),
                        snapshot = snapshot,
                        logs = logs,
                        chain = { ders(end, loose, a) },
                    )
                val own = setOf(Rule.NOT_DER).filter { dates.size == 2 }
                assertEquals(
                    setOf(Rule.DISTRUST_AFTER, unchecked, Rule.PATH_BUDGET_EXCEEDED) + own,
                    e.rules(rejected = true),
                )
                assertEquals(Rule.PATH_BUDGET_EXCEEDED, assertIs<Verdict.Rejected>(e.verdict).rejectingRule)
                assertEquals(dates.size, e.pastDate().size)
                assertEquals(dates, e.pastDate().toSet())
                val shadow = assertNotNull(e.shadow(lenient.form))
                assertEquals(e.verdict.firedRules, assertIs<Verdict.Rejected>(shadow).firedRules)
                // The budget had left no path before the platform's own was looked at, so CT has none to judge.
                assertNull(CtFixtures.ct(e.verdict))
                assertNull(CtFixtures.ct(shadow))
                assertEquals(0, logs.calls.size)
            }
        }
    }

    @Test
    fun `a matcher's failure stays when both rules about loose certificates apply`() {
        val c = cw.root("C")
        val loose = cw.w.withOuterAlgorithm(i, LOOSE)
        val old = cw.expired { cw.cross(i, c) }
        val looseDecoys = decoys(c).map { cw.w.withOuterAlgorithm(it, LOOSE) }
        // It fails on a path of the first search, or only on one of the search with the loose certificates in.
        for (failing in listOf(old, looseDecoys.first())) {
            val evidence =
                PathEvidence { path, at ->
                    check(path.size == 1 || path[at]?.bytesHash != failing.bytesHash) { "a matcher's failure" }
                    emptyList()
                }
            val e =
                run(
                    listOf(end, old) + looseDecoys + iB + loose,
                    policy = lenient,
                    anchors = listOf(a, b, c),
                    snapshot = layers(Dataset.ONECRL to evidence).distrusting(a, b),
                    chain = { ders(end, loose, a) },
                )
            assertEquals(
                setOf(Rule.DISTRUST_AFTER, unchecked, Rule.PATH_BUDGET_EXCEEDED, Rule.NOT_DER, Rule.ENGINE_ERROR),
                e.rules(rejected = true),
            )
            assertEquals(1, e.verdict.findings.count { it is Finding.EngineError })
            assertEquals(2, e.pastDate().size)
        }
    }

    @Test
    fun `CT still judges the path that the platform's own dated root took the place of`() {
        val loose = cw.w.withOuterAlgorithm(i, LOOSE)
        for (dates in listOf(arrayOf(b), arrayOf(a, b))) {
            val e =
                run(
                    listOf(end, loose, iB),
                    policy = lenient,
                    snapshot = logList.distrusting(*dates),
                    chain = { ders(end, loose, a) },
                )
            assertTrue(Rule.CT_UNVERIFIED in e.rules(rejected = true))
            assertEquals(dates.size == 2, Rule.NOT_DER in e.verdict.firedRules)
        }
    }

    @Test
    fun `CT judges the SCTs of a replaced path over that path's own issuer, once for both policies`() {
        // The platform's own issuer has the same name and another key, and both keys verify the leaf.
        val end = withScts()
        val other = cw.w.cert("J", i.subject, a.subject, signer = a.key)
        cw.w.verifies(end, other.key)
        val loose = cw.w.withOuterAlgorithm(other, LOOSE)

        /** What the logs' keys are asked about a chain that is [issuer]'s alone. */
        fun messages(issuer: FixtureCert): List<ByteString> {
            val logs = Scripted()
            run(listOf(end, issuer), policy = lenient, snapshot = logList, logs = logs, chain = { null })
            return logs.calls.map { it.message }
        }
        val logs = Scripted()
        val e =
            run(
                listOf(end, loose, iB),
                policy = lenient,
                snapshot = logList.distrusting(a, b),
                logs = logs,
                chain = { ders(end, loose, a) },
            )
        assertEquals(setOf(Rule.DISTRUST_AFTER, Rule.NOT_DER, unchecked), e.rules(rejected = false))
        assertEquals(CtFixtures.finding(CtStatus.MET), CtFixtures.ct(e.verdict))
        assertEquals(3, logs.calls.size)
        assertEquals(messages(iB), logs.calls.map { it.message })
        assertNotEquals(messages(other), messages(iB))
        // A shadow takes the answer over, and one with a path of its own finds the signatures verified.
        for (shadow in listOf(lenient, lenient.distrusting(Conditions.P256_ISSUERS))) {
            val v = assertNotNull(e.shadow(shadow.form))
            assertTrue(Rule.NOT_DER in v.firedRules)
            assertEquals(CtFixtures.finding(CtStatus.MET), CtFixtures.ct(v))
            assertEquals(3, logs.calls.size)
        }
    }

    /** The roots past their date in the findings, each with whether it is on the reported path. */
    private fun Evaluated.pastDate() =
        verdict.findings
            .filterIsInstance<Finding.PathHit>()
            .filter { it.rule == Rule.DISTRUST_AFTER }
            .map { it.certSha256.toByteString() to it.onReportedPath }

    @Test
    fun `a OneCRL hit is still lifted by a path the platform refuses, which leaves the date unchecked`() {
        val listed = layers(Dataset.ONECRL to listing(i))
        val chain = { ders(end, i, a) }
        assertEquals(
            emptySet(),
            run(listOf(end, i, iB), snapshot = listed, chain = chain).rules(rejected = false),
        )
        val undated = listed.distrusting(cw.root("C"))
        assertEquals(
            setOf(unchecked),
            run(listOf(end, i, iB), snapshot = undated, chain = chain).rules(rejected = false),
        )
        assertEquals(
            setOf(Rule.ONECRL, Rule.DISTRUST_AFTER),
            run(listOf(end, i, iB), snapshot = listed.distrusting(a), chain = chain).rules(rejected = true),
        )
    }

    @Test
    fun `an exemption sees no anchor on a path the platform refused`() {
        val anchored = Exemption.anchorCertIn(listOf(a.bytesHash.toByteArray()))
        val exempt =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(Rule.DISTRUST_AFTER, anchored)
                .exempt(unchecked, anchored)
                .build()
        val refused = run(listOf(end, i), policy = exempt, chain = { refuse() })
        assertEquals(setOf(Rule.DISTRUST_AFTER, unchecked), refused.rules(rejected = true))
        assertEquals(Rule.DISTRUST_AFTER, assertIs<Verdict.Rejected>(refused.verdict).rejectingRule)
        val named = run(listOf(end, i), policy = exempt, chain = { ders(end, i, a) })
        assertEquals(setOf(Rule.DISTRUST_AFTER), named.rules(rejected = false))
    }

    @Test
    fun `a last certificate revokt cannot place as a root is not one`() {
        // The platform's path without its root: the last certificate is an issuer the server sent.
        val rootless = { ders(end, i) }
        for (host in listOf("h.test")) {
            assertEquals(
                setOf(unchecked),
                run(listOf(end, i), host, chain = rootless).rules(rejected = false),
                "the walker's path to A is not the platform's word",
            )
        }
        val strict = run(listOf(end, i), policy = RevoktPolicy.STRICT, chain = rootless)
        assertEquals(setOf(unchecked), strict.rules(rejected = true))
        // A self-signed root that only this host's configuration trusts is one, and a certificate that only looks so is not.
        val own = cw.root("This host's own")
        val under = cw.ca("J", own)
        val leaf = cw.leaf(under)
        val placed = run(listOf(leaf, under), policy = RevoktPolicy.STRICT, chain = { ders(leaf, under, own) })
        assertEquals(emptySet(), placed.rules(rejected = false))
        val name = cw.w.name("Looks self-signed")
        val key = cw.w.key()
        val forged = cw.w.cert("forged", name, name, key, a.key)
        val below = cw.w.cert("below", cw.w.name("leaf.example"), name, cw.w.leafKey(), key)
        val v = run(listOf(below, forged), policy = RevoktPolicy.STRICT, chain = { ders(below, forged) })
        assertEquals(setOf(unchecked), v.rules(rejected = true))
        // An anchor of the store is one though another CA signed it.
        val crossed = run(listOf(end), policy = RevoktPolicy.STRICT, anchors = listOf(a, iB), chain = { ders(end, iB) })
        assertEquals(emptySet(), crossed.rules(rejected = false))
        // A path without its root is not the last word: one that ends at a root is looked for, and put to the platform.
        val rooted =
            run(listOf(end, iB), policy = RevoktPolicy.STRICT, chain = { ders(end, iB) }) { it }
        assertEquals(emptySet(), rooted.rules(rejected = false))
        assertEquals(
            hashes(end, iB),
            rooted.detail().reportedPathSha256s,
            "dates that touch no path do not move the report",
        )
        // One it cannot read is not one either.
        val unread = run(listOf(end, i), policy = RevoktPolicy.STRICT, chain = { ders(end, i) + UNREADABLE })
        assertTrue(unchecked in unread.rules(rejected = true))
    }

    @Test
    fun `under a condition a dated path the platform refused does not stand in for one out of date`() {
        // Step 4 failed. The path to A, which the denylist holds, is out of date; the one to dated B is in date and refused.
        val old = cw.expired { cw.cross(i, a) }
        val lists = layers(Dataset.DENYLIST to listing(a)).distrusting(b)
        val policy =
            RevoktPolicy.DEFAULT
                .distrusting(Conditions.P256_ISSUERS)
                .newBuilder()
                .rule(Rule.DISTRUST_CONDITION_UNCHECKED, Outcome.ALLOW)
                .exempt(Rule.DISTRUST_AFTER, Exemption.hostSuffixIn(listOf("h.test")))
                .build()
        val enforced = run(listOf(end, old, iB), policy = policy, snapshot = lists, chain = { refuse() })
        assertTrue(Rule.DENYLIST in enforced.rules(rejected = true))
        val plain = run(listOf(end, old, iB), snapshot = lists, chain = { refuse() })
        val shadow = assertNotNull(plain.shadow(policy.form))
        assertTrue(Rule.DENYLIST in assertIs<Verdict.Rejected>(shadow).firedRules)
    }

    @Test
    fun `a dated certificate whose own issuer the platform left out is no root`() {
        val aB = cw.cross(a, b)
        val chain = { ders(end, i, aB) }
        val anchors = listOf(b)
        val e = run(listOf(end, i), anchors = anchors, chain = chain)
        assertEquals(setOf(unchecked), e.rules(rejected = false))
        assertEquals(emptyList(), e.verdict.findings.filterIsInstance<Finding.PathHit>())
        // Neither does an exemption see it as the anchor.
        val exempt =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(unchecked, Exemption.anchorCertIn(listOf(aB.bytesHash.toByteArray())))
                .build()
        val strict = run(listOf(end, i), policy = exempt, anchors = anchors, chain = chain)
        assertEquals(setOf(unchecked), strict.rules(rejected = true))
    }

    @Test
    fun `a delegate that leaves out a dated root hides it only when it refuses the whole path`() {
        // Android's own trust manager always names the root, so only a custom delegate does this.
        val chain = { ders(end, i) }
        val e = run(listOf(end, i), chain = chain) { it }
        assertEquals(setOf(Rule.DISTRUST_AFTER), e.rules(rejected = true))
        assertEquals(hashes(end, i, a), e.detail().reportedPathSha256s)
        assertEquals(1, asked)
        assertEquals(setOf(unchecked), run(listOf(end, i), chain = chain).rules(rejected = false))
    }

    @Test
    fun `a refused first path does not end the search for a dated path the platform verifies`() {
        val onlyA = { path: List<ByteArray> -> path.takeIf { it.last().contentEquals(a.der) } ?: refuse() }
        for (presented in listOf(listOf(end, iB, i), listOf(end, i, iB))) {
            for (host in listOf("h.test", null)) {
                val e = run(presented, host, chain = { refuse() }, answer = onlyA)
                assertEquals(setOf(Rule.DISTRUST_AFTER), e.rules(rejected = true))
                assertEquals(hashes(end, i, a), e.detail().reportedPathSha256s)
                assertEquals(2, asked)
            }
        }
    }

    @Test
    fun `under a condition a dated path the platform verifies stands in for one out of date`() {
        val old = cw.expired { cw.cross(i, a) }
        val policy =
            RevoktPolicy.DEFAULT
                .distrusting(Conditions.P256_ISSUERS)
                .newBuilder()
                .rule(Rule.DISTRUST_CONDITION_UNCHECKED, Outcome.ALLOW)
                .build()
        val dates = layers().distrusting(b)
        val e = run(listOf(end, old, iB), policy = policy, snapshot = dates, chain = { refuse() }) { it }
        assertEquals(setOf(Rule.DISTRUST_AFTER), e.rules(rejected = true))
        assertEquals(hashes(end, iB, b), e.detail().reportedPathSha256s)
        val plain = run(listOf(end, old, iB), snapshot = dates, chain = { refuse() }) { it }
        assertEquals(setOf(Rule.DISTRUST_AFTER), assertIs<Verdict.Rejected>(plain.shadow(policy.form)).firedRules)
    }

    @Test
    fun `dates of another root move no exemption to an anchor the platform refused`() {
        // This host's configuration trusts I itself, which the snapshot lacks; it holds B, which signed I.
        val exempt =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NO_SCTS, Outcome.REJECT)
                .exempt(Rule.NO_SCTS, Exemption.anchorCertIn(listOf(b.bytesHash.toByteArray())))
                .build()
        val chain = { ders(end, iB) }
        for (snapshot in listOf(layers(), layers().distrusting(cw.root("C")))) {
            val engine = StubEngine.always(CrliteQueryResult.NO_SCTS)
            val e = run(listOf(end, iB), policy = exempt, snapshot = snapshot, engine = engine, chain = chain)
            assertTrue(Rule.NO_SCTS in e.rules(rejected = true))
            assertEquals(hashes(end, iB), e.detail().reportedPathSha256s)
        }
    }

    @Test
    fun `one clean path is asked about, so a refused one leaves the preload's unasked`() {
        // Spec §10 residual 23: the store's other root is refused for this host, the preload's certificate would pass.
        val c = cw.root("C")
        val iC = cw.cross(i, c)
        val f = cw.fixture(listOf(end, i, iB), listOf(a, b, c), preload = listOf(iC))
        for ((passes, rules) in listOf(b to emptySet(), c to setOf(Rule.DISTRUST_AFTER))) {
            val paths =
                PlatformPaths { _, path ->
                    if (path == null) {
                        ders(end, i, a)
                    } else {
                        path.takeIf { it.last().contentEquals(passes.der) } ?: refuse()
                    }
                }
            val v =
                Run(f.presented, RevoktPolicy.DEFAULT, dated, host = "h.test") { now ->
                    decideOver(f, stepFour = StepFour("h.test", paths))(now)
                }.evaluate().verdict
            assertEquals(rules, v.firedRules)
        }
    }

    @Test
    fun `a dated root that only this host's configuration trusts, and one named by itself, are hits`() {
        val own = cw.root("This host's own")
        val under = cw.ca("J", own)
        val leaf = cw.leaf(under)
        val snapshot = layers().distrusting(own)
        val e = run(listOf(leaf, under), snapshot = snapshot, chain = { ders(leaf, under, own) })
        assertEquals(setOf(Rule.DISTRUST_AFTER), e.rules(rejected = true))
        assertEquals(setOf(Rule.DISTRUST_AFTER), run(listOf(a), chain = { ders(a) }) { it }.rules(rejected = true))
    }

    private class Node(
        val cert: FixtureCert,
        val name: Int,
        val issuer: Int,
        val inDate: Boolean,
    )

    private enum class Mode { HOST, NO_HOST, FAILS }

    /** Three roots, some for other hosts alone and some dated, and one to three certificates of three CAs below them. */
    private inner class World(
        seed: Long,
        private val mode: Mode,
        loose: Boolean,
    ) {
        private val rng = SplitMix64(seed)
        private val cw = ConditionWorld()
        private val keys = List(NAMES) { cw.w.key() }
        private val roots = List(ROOTS) { Node(cw.w.root("R$it", "Root $it", keys[it]), it, it, true) }
        private val issuers =
            (ROOTS until NAMES).flatMap { n -> List(rng.nextInt(1, 4)) { issuer(n, rng.nextInt(n), loose) } }
        private val leafIssuer = rng.nextInt(ROOTS, NAMES)
        private val leaf = cw.leaf(issuers.first { it.name == leafIssuer }.cert)
        private val hostRoots = roots.filter { !chance(3) }
        private val dates = roots.filter { chance(2) }.ifEmpty { roots.take(1) }
        private val presented = rng.shuffled(issuers)
        private val listed = issuers.filter { chance(4) }
        private val dataset = listOf(Dataset.ONECRL, Dataset.CRLSET, Dataset.DENYLIST)[rng.nextInt(3)]

        /** The paths the platform verifies for this host. */
        val valid: List<List<Node>> = above(leafIssuer)
        private val platformPath = valid.ifEmpty { null }?.let { it[rng.nextInt(it.size)] }

        private fun chance(n: Int) = rng.nextInt(n) == 0

        private fun name(n: Int) = cw.w.name(if (n < ROOTS) "Root $n" else "Issuer $n")

        private fun issuer(
            n: Int,
            parent: Int,
            loose: Boolean,
        ): Node {
            val inDate = !chance(4)
            val make = { cw.w.cert("I$n<$parent", name(n), name(parent), keys[n], keys[parent]) }
            val strict = if (inDate) make() else cw.expired(make)
            val cert = if (loose && chance(3)) cw.w.withOuterAlgorithm(strict, LOOSE) else strict
            return Node(cert, n, parent, inDate)
        }

        private fun above(name: Int): List<List<Node>> =
            if (name < ROOTS) {
                hostRoots.filter { it.name == name }.map { listOf(it) }
            } else {
                presented.filter { it.name == name && it.inDate }.flatMap { c ->
                    above(c.issuer).map { listOf(c) + it }
                }
            }

        private fun ders(path: List<Node>) = listOf(leaf.der) + path.map { it.cert.der }

        fun dated(path: List<Node>): Boolean = path.last() in dates

        fun evaluate(
            policy: RevoktPolicy,
            withDates: Boolean = true,
        ): Evaluated {
            val f = cw.fixture(listOf(leaf) + presented.map { it.cert }, roots.map { it.cert })
            val paths =
                PlatformPaths { _, path ->
                    when {
                        path == null -> if (mode == Mode.FAILS) refuse() else ders(assertNotNull(platformPath))
                        valid.any { v -> ders(v).map { it.toList() } == path.map { it.toList() } } -> path
                        else -> refuse()
                    }
                }
            val lists = layers(dataset to listing(*listed.map { it.cert }.toTypedArray()))
            return Run(
                f.presented,
                policy,
                if (withDates) lists.distrusting(*dates.map { it.cert }.toTypedArray()) else lists,
                host = if (mode == Mode.NO_HOST) null else "h.test",
            ) {
                decideOver(f, stepFour = StepFour(if (mode == Mode.NO_HOST) null else "h.test", paths))(it)
            }.evaluate(keepAnswers = true)
        }

        fun reported(e: Evaluated): List<Node> {
            val all = (roots + issuers).associateBy { it.cert.bytesHash }
            return e
                .detail()
                .reportedPathSha256s
                .drop(1)
                .map { all.getValue(it) }
        }
    }

    private fun worlds(check: (World, String, Mode, Boolean) -> Unit) {
        val kinds = listOf(false, true).flatMap { loose -> Mode.entries.map { loose to it } }
        for ((loose, mode) in kinds) {
            for (seed in 1L..WORLDS) {
                val world = World(seed, mode, loose)
                if (world.valid.isNotEmpty()) check(world, "loose=$loose $mode seed=$seed", mode, loose)
            }
        }
    }

    private fun policy(
        base: RevoktPolicy,
        lists: Outcome,
        unseen: Outcome,
    ): RevoktPolicy =
        base
            .newBuilder()
            .rule(Rule.ONECRL, lists)
            .rule(Rule.CRLSET, lists)
            .rule(Rule.DENYLIST, lists)
            .rule(unchecked, unseen)
            .build()

    @Test
    fun `an accepted chain has a path the platform verifies for this host to a root its date spares`() {
        var accepted = 0
        var open = 0
        worlds { world, name, mode, _ ->
            for (lists in Outcome.entries) {
                val e = world.evaluate(policy(RevoktPolicy.DEFAULT, lists, Outcome.REJECT))
                if (e.verdict is Verdict.Accepted) {
                    accepted++
                    assertTrue(world.valid.any { !world.dated(it) }, "$name: the platform verifies no such path")
                    assertTrue(!world.dated(world.reported(e)), "$name: dated")
                }
                // Where DEFAULT allows what it could not see, it says so.
                val v = world.evaluate(policy(RevoktPolicy.DEFAULT, lists, Outcome.ALLOW)).verdict
                if (v is Verdict.Accepted && world.valid.all(world::dated)) {
                    open++
                    assertTrue(unchecked in v.firedRules, "$name: every path of the platform's is dated")
                    assertTrue(mode != Mode.HOST, "$name: the platform named a dated path")
                }
            }
        }
        assertTrue(accepted > 1_000, "$accepted accepted")
        assertTrue(open > 0, "the residual of DEFAULT is there to see")
    }

    @Test
    fun `with every rule rejecting, the dates never turn a rejection into an acceptance`() {
        val strictest =
            Rule.entries
                .fold(RevoktPolicy.STRICT.newBuilder()) { b, rule -> b.rule(rule, Outcome.REJECT) }
                .build()
        var rejected = 0
        worlds { world, name, _, _ ->
            val without = world.evaluate(strictest, withDates = false).verdict
            val with = world.evaluate(strictest)
            if (without is Verdict.Rejected) {
                rejected++
                assertIs<Verdict.Rejected>(with.verdict, name)
            }
            assertEquals(with.verdict.firedRules, assertNotNull(with.shadow(strictest.form)).firedRules, name)
        }
        assertTrue(rejected > 500, "$rejected rejected")
    }

    internal companion object {
        private const val ROOTS = 3
        private const val NAMES = 6
        private const val WORLDS = 600L

        /** An outer algorithm with a long-form length, which takes no key to put on a certificate. */
        val LOOSE: ByteArray = TestDer.seq(TestDer.oid(SymOids.SIGNATURE), TestDer.bytes(0x05, 0x81, 0x00))

        /** Strict DER that is no certificate. */
        private val UNREADABLE: ByteArray = TestDer.seq(TestDer.tlv(0x05))
    }
}
