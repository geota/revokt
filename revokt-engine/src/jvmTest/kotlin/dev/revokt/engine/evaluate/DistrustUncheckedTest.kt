// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.walker.FakeFallback
import dev.revokt.engine.walker.MatchKeys
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.testing.FixtureCert
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `DISTRUST_AFTER_UNCHECKED` (spec §4.2 "What revokt cannot see"): the reported path's root or leaf could not be held against
 * the dates. `DEFAULT` allows and `STRICT` rejects; with no path the path's own rule speaks.
 */
class DistrustUncheckedTest {
    private val cw = ConditionWorld()
    private val root = cw.root("A")
    private val other = cw.root("B")
    private val i = cw.ca("I", root)
    private val leaf = cw.leaf(i)
    private val unchecked = Rule.DISTRUST_AFTER_UNCHECKED

    /** The dates of a root that nothing here ends at. */
    private val dates = layers().distrusting(other)

    /** With the dates, [run] fires [before], what it fires without them, and [expected], at each preset's outcome. */
    private fun assertRules(
        name: String,
        before: Set<Rule>,
        expected: Set<Rule>,
        run: (RevoktPolicy, GenerationSnapshot) -> Run,
    ) {
        for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            val without = run(policy, layers()).evaluate().verdict
            assertEquals(before, without.firedRules, "$name without the dates")
            val e = run(policy, dates).evaluate(keepAnswers = true)
            assertEquals(before + expected, e.verdict.firedRules, name)
            assertEquals(without.path, e.verdict.path, name)
            val rejects = without is Verdict.Rejected || (policy == RevoktPolicy.STRICT && expected.isNotEmpty())
            assertEquals(rejects, e.verdict is Verdict.Rejected, name)
            e.shadow(policy.form)?.let { assertEquals(e.verdict.firedRules, it.firedRules, "$name in the shadow") }
        }
    }

    @Test
    fun `no path, whatever the status, fires the path's own rule alone`() {
        val f = cw.fixture(listOf(leaf), listOf(root))
        assertRules("NO_ISSUER", setOf(Rule.NO_ISSUER), emptySet()) { policy, s ->
            cw.run(listOf(leaf), listOf(root), policy, snapshot = s)
        }
        for (status in listOf(PathStatus.NOT_DER, PathStatus.PATH_BUDGET_EXCEEDED, PathStatus.PARSE_FAILED)) {
            assertRules("$status", setOf(Rule.valueOf(status.name)), emptySet()) { policy, s ->
                Run(f.presented, policy, s) { decision(status) }
            }
        }
        assertRules("clock", setOf(Rule.ENGINE_ERROR), emptySet()) { policy, s ->
            Run(f.presented, policy, s, clock = { error("clock") }) { Run.decideFixture(f, null, it) }
        }
        assertRules("walk", setOf(Rule.ENGINE_ERROR), emptySet()) { policy, s ->
            Run(f.presented, policy, s) { error("walk") }
        }
    }

    @Test
    fun `a path that ends at a preload certificate has no root to hold against a date`() {
        val gone = listOf(cw.root("Elsewhere"))
        assertRules("preload", emptySet(), setOf(unchecked)) { policy, s ->
            cw.run(listOf(leaf), gone, policy, preload = listOf(i), snapshot = s)
        }
        val e = cw.run(listOf(leaf), gone, RevoktPolicy.DEFAULT, preload = listOf(i), snapshot = dates).evaluate()
        assertEquals(TerminalKind.PRELOAD, e.detail().terminalKind)
        assertNull(e.verdict.path.anchorCertSha256)
        assertNull(e.detail().rewalkEnd, "a missing root alone starts no search")
        // A preload certificate with a dated root's key is no root either.
        val listed = layers().distrusting(i)
        val v = cw.run(listOf(leaf), gone, RevoktPolicy.DEFAULT, preload = listOf(i), snapshot = listed).evaluate()
        assertEquals(setOf(unchecked), v.verdict.firedRules)
    }

    @Test
    fun `a chain whose only path is out of date is unchecked, and a dated root there is still a hit`() {
        val old = cw.expired { cw.cross(i, root) }
        assertRules("expired", emptySet(), setOf(unchecked)) { policy, s ->
            cw.run(listOf(leaf, old), listOf(root), policy, snapshot = s)
        }
        val v = cw.run(listOf(leaf, old), listOf(root), RevoktPolicy.DEFAULT, snapshot = layers().distrusting(root))
        assertEquals(setOf(Rule.DISTRUST_AFTER, unchecked), assertIs<Verdict.Rejected>(v.evaluate().verdict).firedRules)
    }

    @Test
    fun `a preload path reported for an allowed hit beside a root path out of date is unchecked`() {
        val old = cw.expired { cw.cross(i, root) }
        val x = cw.ca("X", cw.root("Not held"))
        val toPreload = cw.cross(i, x)
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.ONECRL, Outcome.ALLOW)
                .build()
        val snapshot = listed(toPreload).distrusting(other)
        val run = cw.run(listOf(leaf, old, toPreload), listOf(root), policy, preload = listOf(x), snapshot = snapshot)
        val e = run.evaluate()
        assertEquals(TerminalKind.PRELOAD, e.detail().terminalKind)
        assertEquals(setOf(Rule.ONECRL, unchecked), e.verdict.firedRules)
        // A dated root on the path out of date stands before it.
        val dated = listed(toPreload).distrusting(root)
        val hit = cw.run(listOf(leaf, old, toPreload), listOf(root), policy, preload = listOf(x), snapshot = dated)
        assertTrue(Rule.DISTRUST_AFTER in assertIs<Verdict.Rejected>(hit.evaluate().verdict).firedRules)
    }

    @Test
    fun `a root or leaf that cannot be read is unchecked, an issuer between them is not`() {
        val certs = listOf(leaf, i, root).map { MatchKeys.of(WalkerCerts.parse(it.der)) }
        for (index in certs.indices) {
            val tester = PathTester(PathRules(emptyMap(), dates = distrustFile(other to PAST)))
            val clean = tester.add(FoundPath(certs.mapIndexed { n, c -> c.takeIf { n != index } }, TerminalKind.ANCHOR))
            val result = tester.result()
            assertNull(result.failure, "no L1/L2 dataset was asked")
            assertEquals(index == 1, clean, "$index")
            assertEquals(index == 1, result.distrustTested, "$index")
            assertEquals(if (index == 1) emptySet() else setOf(unchecked), result.rules)
        }
    }

    @Test
    fun `what a path taken away afterwards fired stands beside the new status`() {
        // B177's chain: the walk ends at P, a preload certificate, because Q above it is not strict DER.
        val g = cw.w.cert("G", cw.w.name("G"), cw.w.name("Gone"))
        val strictQ = cw.ca("Q", g)
        val p = cw.ca("P", strictQ)
        val under = cw.leaf(p)
        val q = cw.w.withOuterAlgorithm(strictQ, DistrustPlatformTest.LOOSE)

        fun rules(
            snapshot: GenerationSnapshot,
            policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        ): Verdict =
            cw
                .run(listOf(under, q), listOf(root), policy, preload = listOf(p, g), snapshot = snapshot)
                .evaluate()
                .verdict
        assertEquals(setOf(unchecked), rules(dates).firedRules)
        assertEquals(setOf(Rule.NOT_DER), rules(listed(q)).firedRules)
        // A policy that allows NOT_DER must not allow more than it did before the status changed.
        val lenient =
            RevoktPolicy.STRICT
                .newBuilder()
                .rule(Rule.NOT_DER, Outcome.ALLOW)
                .build()
        val v = assertIs<Verdict.Rejected>(rules(listed(q).distrusting(other), lenient))
        assertEquals(setOf(Rule.NOT_DER, unchecked), v.firedRules)
    }

    @Test
    fun `a fallback path ends at an anchor and is judged alone`() {
        val lone = cw.w.cert("lone", cw.w.name("leaf.example"), cw.w.name("Unseen"), cw.w.leafKey())
        val f =
            WalkerFixture(
                "fb",
                "",
                listOf(lone.der),
                listOf(root.der, other.der),
                cw.w.ok,
                cw.fixture(listOf(lone), listOf(root)).walk,
            )
        val iB = cw.cross(i, other)

        fun verdict(anchor: Pair<FixtureCert, FixtureCert>) =
            Run.of(f, snapshot = dates, fallback = FakeFallback.finds(lone, anchor.first, anchor.second)).evaluate()
        assertEquals(emptySet(), assertIs<Verdict.Accepted>(verdict(i to root).verdict).firedRules)
        val dated = verdict(iB to other)
        assertEquals(setOf(Rule.DISTRUST_AFTER), assertIs<Verdict.Rejected>(dated.verdict).firedRules)
        assertNull(dated.detail().rewalkEnd)
    }

    @Test
    fun `a caller's verified path is judged alone, its last certificate a root where revokt can place it`() {
        val iB = cw.cross(i, other)
        val rig = EvaluatorRig(cw.fixture(listOf(leaf, i, iB), listOf(root, other)), generation = dates)

        fun rules(vararg path: FixtureCert): Set<Rule> =
            rig.evaluate(EvaluationRequest.Builder().verifiedPath(path.map { it.der }).build()).firedRules
        assertEquals(emptySet(), rules(leaf, i, root))
        assertEquals(setOf(Rule.DISTRUST_AFTER), rules(leaf, iB, other))
        assertEquals(setOf(unchecked), rules(leaf, iB), "the caller left the root out")
        assertEquals(setOf(Rule.DISTRUST_AFTER), rules(other), "a leaf that is an anchor")
        val own = cw.root("Own")
        val under = cw.ca("J", own)
        val below = cw.leaf(under)
        val wider = EvaluatorRig(cw.fixture(listOf(below), listOf(root, other)), generation = dates)
        val request = EvaluationRequest.Builder().verifiedPath(listOf(below, under, own).map { it.der }).build()
        assertEquals(emptySet(), wider.evaluate(request).firedRules, "a self-signed root the snapshot lacks")
        // The snapshot is consulted for the dates only, and the detail says so.
        val verdict =
            rig.evaluate(
                EvaluationRequest.Builder().verifiedPath(listOf(leaf, i, root).map { it.der }).build(),
            )
        assertEquals(WalkerHarness.SNAPSHOT_ID, rig.detailOrNull(verdict)?.anchorSnapshotId)
    }

    @Test
    fun `a throw in the path rules leaves the date unchecked`() {
        val bad =
            dev.revokt.engine.generation
                .PathEvidence { _, _ -> error("matcher") }
        val failing = layers(Dataset.ONECRL to bad).distrusting(other)
        val e = cw.run(listOf(leaf, i), listOf(root), RevoktPolicy.DEFAULT, snapshot = failing).evaluate()
        assertEquals(setOf(Rule.ENGINE_ERROR), e.verdict.firedRules, "the root was held against the dates all the same")
        val thrown =
            Run(cw.fixture(listOf(leaf, i), listOf(root)).presented, RevoktPolicy.STRICT, dates) { now ->
                val d = Run.decideFixture(cw.fixture(listOf(leaf, i), listOf(root)), null, now)
                // A decision whose certificates throw when they are read.
                dev.revokt.engine.walker.PathDecision(
                    d.path,
                    d.detail,
                    d.issuerKeys,
                    d.serial,
                    d.scts,
                    d.findings,
                    d.parses,
                    object : AbstractList<Nothing>() {
                        override val size = 3

                        override fun get(index: Int) = error("unreadable")
                    },
                )
            }.evaluate()
        assertTrue(unchecked in assertIs<Verdict.Rejected>(thrown.verdict).firedRules)
    }

    @Test
    fun `it fires beside a CRLite answer, and a dated root beside REVOKED`() {
        val engine = StubEngine.always(CrliteQueryResult.REVOKED)
        val snapshot = layers().distrusting(root)
        val v = cw.run(listOf(leaf, i), listOf(root), RevoktPolicy.DEFAULT, snapshot = snapshot, engine = engine)
        val verdict = assertIs<Verdict.Rejected>(v.evaluate().verdict)
        assertEquals(setOf(Rule.REVOKED, Rule.DISTRUST_AFTER), verdict.firedRules)
        assertEquals(Rule.REVOKED, verdict.rejectingRule, "precedence")
    }
}
