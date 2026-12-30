// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.MatchKeys
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.RewalkEnd
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.bytesHash
import dev.revokt.testing.FixtureCert
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `DISTRUST_AFTER` (spec §4.2): a root is trusted only for certificates issued up to its date, on which path that is decided,
 * and that a server which chooses the certificates revokt sees cannot choose its way past it.
 */
class DistrustPathTest {
    private val cw = ConditionWorld()
    private val presets = listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)
    private val a = cw.root("A")
    private val b = cw.root("B")
    private val i = cw.ca("I", a)
    private val iB = cw.cross(i, b)
    private val end = cw.leaf(i)
    private val dated = layers().distrusting(a)

    private fun run(
        vararg presented: FixtureCert,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        anchors: List<FixtureCert> = listOf(a, b),
        snapshot: dev.revokt.engine.generation.GenerationSnapshot = dated,
    ): Evaluated = cw.run(presented.toList(), anchors, policy, snapshot = snapshot).evaluate(keepAnswers = true)

    private fun Evaluated.rejectedBy(
        vararg rules: Rule,
        at: String = "",
    ): Verdict.Rejected {
        val v = assertIs<Verdict.Rejected>(verdict, at)
        assertEquals(rules.toSet(), v.firedRules, at)
        assertEquals(rules.first(), v.rejectingRule, at)
        return v
    }

    private fun Evaluated.accepted(vararg path: FixtureCert): Verdict {
        assertEquals(emptySet(), assertIs<Verdict.Accepted>(verdict).firedRules)
        assertEquals(path.map { it.bytesHash }, detail().reportedPathSha256s)
        return verdict
    }

    private fun hit(
        root: FixtureCert,
        onReportedPath: Boolean = true,
    ) = hit(Rule.DISTRUST_AFTER, root, onReportedPath)

    private fun of(c: FixtureCert): PathMatchCertificate = MatchKeys.of(WalkerCerts.parse(c.der))

    @Test
    fun `a leaf issued after the root's date is rejected in both presets, one issued at it is not`() {
        for (policy in presets) {
            val v = run(end, i, policy = policy).rejectedBy(Rule.DISTRUST_AFTER)
            assertEquals(listOf(hit(a)), hits(v))
            assertNull(hits(v).single().recordId)
            for (second in listOf(end.issuedAt, end.issuedAt + 1)) {
                run(end, i, policy = policy, snapshot = layers().dated(a to second)).accepted(end, i, a)
            }
            run(
                end,
                i,
                policy = policy,
                snapshot = layers().dated(a to end.issuedAt - 1),
            ).rejectedBy(Rule.DISTRUST_AFTER)
        }
    }

    @Test
    fun `half a second after the date is after it, and a leaf with no readable start of validity is a hit`() {
        fun result(notBefore: Long?): PathLayerResult {
            val leaf = Issued(of(end), notBefore)
            val tester = PathTester(PathRules(emptyMap(), dates = distrustFile(a to end.issuedAt)))
            tester.add(FoundPath(listOf(leaf, of(i), of(a)), TerminalKind.ANCHOR))
            return tester.result()
        }
        val date = end.issuedAt * 1_000
        assertEquals(emptySet(), result(date).rules)
        for (late in listOf(date + 1, date + 500, null)) {
            assertEquals(setOf(Rule.DISTRUST_AFTER), result(late).rules, "$late")
            assertTrue(result(late).distrustTested, "$late: the test is complete")
        }
    }

    @Test
    fun `a certificate whose start has a fraction or is no time is not strict DER and ends there`() {
        for (start in listOf("20261001000000.5Z", "20261301000000Z", "soon")) {
            val times =
                TestDer.seq(
                    TestDer.tlv(0x18, TestDer.ascii(start)),
                    TestDer.tlv(0x18, TestDer.ascii("20501231235959Z")),
                )
            val leaf = cw.w.withValidity(times) { cw.leaf(i) }
            for (policy in presets) {
                val v = assertIs<Verdict.Rejected>(run(leaf, i, policy = policy).verdict, start)
                assertEquals(setOf(Rule.NOT_DER), v.firedRules, start)
            }
        }
    }

    @Test
    fun `only the root a path ends at is held against the dates`() {
        // I's own key, and B's, are listed; the path goes through one and ends at neither.
        run(end, i, snapshot = layers().distrusting(i, b, end)).accepted(end, i, a)
        // A dated root cross-signed by an undated one.
        val aB = cw.cross(a, b)
        run(end, i, aB, anchors = listOf(b)).accepted(end, i, aB, b)
    }

    @Test
    fun `a key is matched, so another certificate of the root is the same root`() {
        val again = cw.root("A", a.key)
        assertTrue(again.bytesHash != a.bytesHash)
        val v = run(end, i, anchors = listOf(again)).rejectedBy(Rule.DISTRUST_AFTER)
        assertEquals(listOf(hit(again)), hits(v))
        // A root with its name and another key is another root.
        val namesake = cw.root("A")
        val other = cw.ca("J", namesake)
        run(cw.leaf(other).also { cw.w.verifies(it, other.key) }, other, anchors = listOf(namesake))
            .let { assertIs<Verdict.Accepted>(it.verdict) }
    }

    @Test
    fun `a leaf that is itself the anchor is held against its own date`() {
        run(a).rejectedBy(Rule.DISTRUST_AFTER)
        run(b).accepted(b)
    }

    @Test
    fun `a path to a root with no date lifts the hit, whatever order the server sends`() {
        assertEquals(listOf(hit(a, onReportedPath = false)), hits(run(end, i, iB).accepted(end, iB, b)))
        // The walk stops at B's path, so A's is not found.
        assertEquals(emptyList(), hits(run(end, iB, i).accepted(end, iB, b)))
        run(end, i, iB, snapshot = layers().distrusting(a, b)).rejectedBy(Rule.DISTRUST_AFTER)
    }

    @Test
    fun `a certificate out of date neither lifts the hit nor hides it`() {
        val old = cw.expired { cw.cross(i, b) }
        for (presented in listOf(listOf(end, i, old), listOf(end, old, i))) {
            val v = run(*presented.toTypedArray()).rejectedBy(Rule.DISTRUST_AFTER)
            assertEquals(hashes(end, i, a), run(*presented.toTypedArray()).detail().reportedPathSha256s)
            assertEquals(listOf(hit(a)), hits(v))
        }
        // The root's own dates do not count, as a trust anchor's never do.
        val oldRoot = cw.expired { cw.root("Old", a.key) }
        val under = cw.ca("K", oldRoot)
        val leaf = cw.leaf(under)
        run(leaf, under, anchors = listOf(oldRoot, b)).rejectedBy(Rule.DISTRUST_AFTER)
    }

    @Test
    fun `decoys that spend the search's budget leave the hit`() {
        val decoys = List(300) { cw.w.cert("J$it", i.subject, cw.w.name("Nobody $it")) }
        val f = cw.fixture(listOf(end, i) + decoys + iB, listOf(a, b))
        val e = Run(f.presented, snapshot = dated) { WalkerHarness.decide(f, null) }.evaluate()
        e.rejectedBy(Rule.DISTRUST_AFTER)
        assertEquals(RewalkEnd.BUDGET, e.detail().rewalkEnd)
        assertEquals(PathStatus.FOUND, e.verdict.path.status)
    }

    @Test
    fun `an unreadable issuer takes nothing from the hit, and one that is not strict DER hides none`() {
        val path = listOf(of(end), null, of(a))
        val tester = PathTester(PathRules(emptyMap(), dates = distrustFile(a to PAST)))
        tester.add(FoundPath(path, TerminalKind.ANCHOR))
        assertEquals(setOf(Rule.DISTRUST_AFTER), tester.result().rules)
        assertTrue(tester.result().distrustTested)
        assertNull(tester.result().failure)
        // A copy of the honest certificate that is not strict DER, sent beside it.
        run(end, cw.w.withOuterAlgorithm(i, DistrustPlatformTest.LOOSE), i).rejectedBy(Rule.DISTRUST_AFTER)
    }

    @Test
    fun `an expired certificate does not hide a dated root above one that is not strict DER`() {
        val loose = cw.w.withOuterAlgorithm(i, DistrustPlatformTest.LOOSE)
        val old = cw.expired { cw.cross(i, b) }
        val lists = layers(Dataset.ONECRL to listing(cw.root("Z")))
        for (snapshot in listOf(layers(), lists)) {
            for (presented in listOf(listOf(end, loose, old), listOf(end, old, loose))) {
                val without = run(*presented.toTypedArray(), snapshot = snapshot)
                assertEquals(emptySet(), assertIs<Verdict.Accepted>(without.verdict).firedRules)
                val e = run(*presented.toTypedArray(), snapshot = snapshot.distrusting(a))
                e.rejectedBy(Rule.NOT_DER, Rule.DISTRUST_AFTER_UNCHECKED)
                assertEquals(PathStatus.NOT_DER, e.verdict.path.status)
                assertEquals(
                    listOf(hit(a, onReportedPath = false)),
                    e.verdict.findings.filterIsInstance<Finding.PathHit>(),
                )
                assertTrue(Rule.NOT_DER in assertNotNull(e.shadow(RevoktPolicy.STRICT.form)).firedRules)
            }
            // Another certificate that is not strict DER leads to a root with no date, so the platform can use that.
            val looseB = cw.w.withOuterAlgorithm(iB, DistrustPlatformTest.LOOSE)
            val open = run(end, loose, old, looseB, snapshot = snapshot.distrusting(a))
            assertEquals(setOf(Rule.DISTRUST_AFTER_UNCHECKED), assertIs<Verdict.Accepted>(open.verdict).firedRules)
        }
        // One out of date itself is no path the platform uses.
        val oldLoose = cw.w.withOuterAlgorithm(cw.expired { cw.cross(i, a) }, DistrustPlatformTest.LOOSE)
        assertEquals(
            setOf(Rule.DISTRUST_AFTER_UNCHECKED),
            assertIs<Verdict.Accepted>(run(end, oldLoose, old).verdict).firedRules,
        )
    }

    @Test
    fun `an allowed or exempt hit of another rule does not pick a path past the date`() {
        // The path to A is listed and dated, B's is listed alone. Neither is clean, so the first found is reported, and it
        // answers with every hit of its own.
        val anchorB = Exemption.anchorCertIn(listOf(b.bytesHash.toByteArray()))
        val policies =
            listOf(
                RevoktPolicy.DEFAULT
                    .newBuilder()
                    .rule(Rule.ONECRL, Outcome.ALLOW)
                    .build(),
                RevoktPolicy.DEFAULT
                    .newBuilder()
                    .exempt(Rule.ONECRL, anchorB)
                    .build(),
            )
        for (policy in policies) {
            val both = Dataset.ONECRL to listing(i, iB)
            val first = run(end, i, iB, policy = policy, snapshot = layers(both).distrusting(a))
            assertEquals(hashes(end, i, a), first.detail().reportedPathSha256s)
            assertEquals(setOf(Rule.ONECRL, Rule.DISTRUST_AFTER), assertIs<Verdict.Rejected>(first.verdict).firedRules)
            // B is no dated root, so this one is accepted for what it is.
            val second = run(end, iB, i, policy = policy, snapshot = layers(both).distrusting(a))
            assertEquals(hashes(end, iB, b), second.detail().reportedPathSha256s)
            assertEquals(setOf(Rule.ONECRL), assertIs<Verdict.Accepted>(second.verdict).firedRules)
            // A listed leaf is on every path, so nothing is searched and the first path's root is judged.
            run(end, i, iB, policy = policy, snapshot = layers(Dataset.ONECRL to listing(end)).distrusting(a))
                .let { assertTrue(Rule.DISTRUST_AFTER in assertIs<Verdict.Rejected>(it.verdict).firedRules) }
        }
        // Allowed itself, it still counts as a hit, and never hides OneCRL's.
        val allowed =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.DISTRUST_AFTER, Outcome.ALLOW)
                .build()
        run(end, i, policy = allowed, snapshot = layers(Dataset.ONECRL to listing(i)).distrusting(a))
            .rejectedBy(Rule.ONECRL, Rule.DISTRUST_AFTER)
    }

    @Test
    fun `a condition and a date each keep their own answer on one path and between two`() {
        val p = cw.root("P", cw.p256())
        val j = cw.ca("J", p)
        val jB = cw.cross(j, b)
        val leaf = cw.leaf(j)
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)
        val anchors = listOf(p, b)

        fun both(
            vararg roots: FixtureCert,
            presented: List<FixtureCert> = listOf(leaf, j, jB),
        ) = run(*presented.toTypedArray(), policy = policy, anchors = anchors, snapshot = layers().distrusting(*roots))
        // The condition distrusts P's path, the date B's: no path passes both, in either order.
        for (presented in listOf(listOf(leaf, j, jB), listOf(leaf, jB, j))) {
            val v = assertIs<Verdict.Rejected>(both(b, presented = presented).verdict)
            assertEquals(1, v.firedRules.size, "the reported path's own: ${v.firedRules}")
        }
        both(p, presented = listOf(leaf, j)).rejectedBy(Rule.DISTRUST_CONDITION, Rule.DISTRUST_AFTER)
        both(a).accepted(leaf, jB, b)
        both(p).accepted(leaf, jB, b)
    }

    @Test
    fun `an exemption by anchor lifts the hit on a path in date and sees no anchor on one that is not`() {
        val anchored = Exemption.anchorCertIn(listOf(a.bytesHash.toByteArray()))
        val exempt =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(Rule.DISTRUST_AFTER, anchored)
                .build()
        val v = run(end, i, policy = exempt).verdict
        assertEquals(setOf(Rule.DISTRUST_AFTER), assertIs<Verdict.Accepted>(v).firedRules)
        assertEquals(listOf(Rule.DISTRUST_AFTER), v.findings.filterIsInstance<Finding.Exempted>().map { it.rule })
        val old = cw.expired { cw.cross(i, a) }
        val lenient = exempt.newBuilder().rule(Rule.DISTRUST_AFTER_UNCHECKED, Outcome.ALLOW).build()
        run(end, old, policy = lenient).rejectedBy(Rule.DISTRUST_AFTER, Rule.DISTRUST_AFTER_UNCHECKED)
        // exemptAnchors covers no evidence rule.
        val anchors =
            RevoktPolicy.STRICT
                .newBuilder()
                .exemptAnchors(listOf(a.bytesHash.toByteArray()))
                .build()
        run(end, i, policy = anchors).rejectedBy(Rule.DISTRUST_AFTER)
    }

    @Test
    fun `without the dates nothing is asked, and the shadow answers as the enforced policy does with them`() {
        run(end, i, iB, snapshot = layers()).accepted(end, i, a)
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.DISTRUST_AFTER, Outcome.ALLOW)
                .build()
        val e = run(end, i, policy = policy)
        assertEquals(setOf(Rule.DISTRUST_AFTER), assertIs<Verdict.Accepted>(e.verdict).firedRules)
        val shadow = assertIs<Verdict.Rejected>(assertNotNull(e.shadow(RevoktPolicy.STRICT.form)))
        assertEquals(setOf(Rule.DISTRUST_AFTER), shadow.firedRules)
        assertEquals(hits(e.verdict), hits(shadow))
        val conditioned = assertNotNull(e.shadow(policy.distrusting(P256_ISSUERS).form))
        assertEquals(
            setOf(Rule.DISTRUST_AFTER),
            conditioned.firedRules,
            "a path of its own is held against the dates too",
        )
    }

    /** [cert] valid from [notBefore]. */
    private class Issued(
        cert: PathMatchCertificate,
        override val notBefore: Long?,
    ) : PathMatchCertificate by cert
}
