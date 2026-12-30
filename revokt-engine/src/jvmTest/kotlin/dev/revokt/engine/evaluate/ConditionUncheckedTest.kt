// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.DistrustCondition
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.Conditions.P256_ANYWHERE
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.evaluate.Conditions.P256_LEAF
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.MatchKeys
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.SymOids
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull

/**
 * `DISTRUST_CONDITION_UNCHECKED` (spec §4.1 "On a path"): with a condition it fires unless the reported path was tested in full, so
 * `DEFAULT` rejects what it otherwise lets pass; without one it never fires.
 */
class ConditionUncheckedTest {
    private val cw = ConditionWorld()
    private val root = cw.root("Root")
    private val i = cw.ca("I", root)
    private val leaf = cw.leaf(i)

    /**
     * What `DEFAULT` gives [run] without a condition ([before]), and that a condition adds the unchecked rule alone.
     */
    private fun assertUnchecked(
        name: String,
        before: Set<Rule>,
        condition: DistrustCondition = P256_ISSUERS,
        run: (RevoktPolicy) -> Run,
    ) {
        val without = run(RevoktPolicy.DEFAULT).evaluate().verdict
        assertEquals(before, without.firedRules, name)
        val v = run(RevoktPolicy.DEFAULT.distrusting(condition)).evaluate().verdict
        assertEquals(before + Rule.DISTRUST_CONDITION_UNCHECKED, assertIs<Verdict.Rejected>(v, name).firedRules, name)
        assertEquals(without.path, v.path, name)
        assertEquals(emptyList(), distrusted(v), name)
        val allowing =
            RevoktPolicy.DEFAULT
                .distrusting(condition)
                .newBuilder()
                .rule(Rule.DISTRUST_CONDITION_UNCHECKED, Outcome.ALLOW)
                .build()
        assertEquals(without is Verdict.Rejected, run(allowing).evaluate().verdict is Verdict.Rejected, name)
    }

    @Test
    fun `no path, whatever the status, is unchecked`() {
        val garbage = TestDer.seq(TestDer.tlv(0x05))
        val f = cw.fixture(listOf(leaf), listOf(root))
        assertUnchecked("NO_ISSUER", setOf(Rule.NO_ISSUER)) { cw.run(listOf(leaf), listOf(root), it) }
        assertUnchecked("PARSE_FAILED", setOf(Rule.PARSE_FAILED)) { policy ->
            val bad = cw.fixture(listOf(leaf), listOf(root)).let { listOf(garbage) + it.presented }
            Run(bad, policy, layers()) { now ->
                Run.decideFixture(
                    dev.revokt.engine.walker
                        .WalkerFixture("x", "", bad, f.snapshot, f.ok, f.walk),
                    null,
                    now,
                )
            }
        }
        for (status in listOf(PathStatus.NOT_DER, PathStatus.PATH_BUDGET_EXCEEDED, PathStatus.NO_ISSUER)) {
            assertUnchecked("$status", setOf(Rule.valueOf(status.name))) { policy ->
                Run(f.presented, policy, layers()) { decision(status) }
            }
        }
    }

    @Test
    fun `a throw before or during the walk is unchecked`() {
        val f = cw.fixture(listOf(leaf, i), listOf(root))
        assertUnchecked("clock", setOf(Rule.ENGINE_ERROR)) { policy ->
            Run(f.presented, policy, layers(), clock = { error("clock") }) { Run.decideFixture(f, null, it) }
        }
        assertUnchecked("walk", setOf(Rule.ENGINE_ERROR)) { policy ->
            Run(f.presented, policy, layers()) { error("walk") }
        }
    }

    @Test
    fun `a throw once the path was tested in full leaves the condition answered`() {
        val engine = StubEngine { throw IllegalStateException("query") }
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)
        val e = cw.run(listOf(leaf, i), listOf(root), policy, engine = engine).evaluate()
        assertEquals(setOf(Rule.ENGINE_ERROR), assertIs<Verdict.Accepted>(e.verdict).firedRules)
        // A hit stands beside the throw.
        val p = cw.ca("P", root, cw.p256())
        val hit = cw.run(listOf(cw.leaf(p), p), listOf(root), policy, engine = engine).evaluate().verdict
        assertEquals(setOf(Rule.DISTRUST_CONDITION, Rule.ENGINE_ERROR), assertIs<Verdict.Rejected>(hit).firedRules)
    }

    @Test
    fun `a path the dates report in place of a tested one must be tested in full too`() {
        val other = cw.root("Other")
        val iOther = cw.cross(i, other)

        fun path(vararg certs: FixtureCert?) =
            FoundPath(certs.map { c -> c?.let { MatchKeys.of(WalkerCerts.parse(it.der)) } }, TerminalKind.ANCHOR)
        val rules =
            PathRules(emptyMap(), P256_ISSUERS, cw.origins(listOf(root, other)), distrustFile(other to PAST))

        fun result(
            replaced: FixtureCert?,
            replacement: FixtureCert?,
        ): PathLayerResult {
            val tester = PathTester(rules)
            // The dates need the leaf, which a condition on issuers does not.
            tester.add(path(null, replaced, root))
            tester.add(path(leaf, replacement, other))
            return tester.result()
        }
        for ((replaced, replacement) in listOf(i to iOther, i to null, null to iOther, null to null)) {
            val r = result(replaced, replacement)
            assertEquals(1, r.reported)
            assertEquals(replaced != null && replacement != null, r.conditionTested, "both paths, in full")
            assertEquals(setOf(Rule.DISTRUST_AFTER), r.rules)
        }
    }

    @Test
    fun `it fires with no L1 or L2 generation and with CRLite unasked`() {
        for (snapshot in listOf(snapshot(), listed())) {
            assertUnchecked("$snapshot", setOf(Rule.NO_ISSUER)) {
                cw.run(listOf(leaf), listOf(root), it, snapshot = snapshot)
            }
            val clean =
                cw
                    .run(
                        listOf(leaf, i),
                        listOf(root),
                        RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS),
                        snapshot = snapshot,
                    ).evaluate()
            assertEquals(emptySet(), assertIs<Verdict.Accepted>(clean.verdict).firedRules)
        }
    }

    @Test
    fun `a path that ends at a preload certificate is tested in full only by a condition that spares issuers`() {
        val preloaded = listOf(i)
        val gone = listOf(cw.root("Elsewhere"))
        for (condition in listOf(P256_ISSUERS, P256_ANYWHERE)) {
            assertUnchecked("$condition", emptySet(), condition) { cw.run(listOf(leaf), gone, it, preload = preloaded) }
        }
        val leafOnly = RevoktPolicy.DEFAULT.distrusting(P256_LEAF)
        val e = cw.run(listOf(leaf), gone, leafOnly, preload = preloaded).evaluate()
        assertEquals(emptySet(), assertIs<Verdict.Accepted>(e.verdict).firedRules)
        assertEquals(TerminalKind.PRELOAD, e.detail().terminalKind)
        // A hit on what can be read stands beside what cannot.
        val p = cw.ca("P", root, cw.p256())
        val under = cw.leaf(p)
        val both =
            cw
                .run(listOf(under), gone, RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS), preload = listOf(p))
                .evaluate()
        assertEquals(
            setOf(Rule.DISTRUST_CONDITION, Rule.DISTRUST_CONDITION_UNCHECKED),
            assertIs<Verdict.Rejected>(both.verdict).firedRules,
        )
        assertEquals(listOf(distrusted(p, isIssuer = true, restedOnUnknown = true)), distrusted(both.verdict))
    }

    @Test
    fun `a chain whose only path is out of date is unchecked`() {
        val old = cw.expired { cw.cross(i, root) }
        assertUnchecked("expired", emptySet()) { cw.run(listOf(leaf, old), listOf(root), it) }
        // Also for a condition the leaf alone decides: the platform's path is another one.
        assertUnchecked("expired", emptySet(), P256_LEAF) { cw.run(listOf(leaf, old), listOf(root), it) }
        // A server cannot make DEFAULT accept a P-256 issuer by an expired certificate that hides it.
        val p = cw.ca("P", root, cw.p256())
        val oldP = cw.expired { cw.cross(p, root) }
        val under = cw.leaf(p)
        val v =
            cw.run(listOf(under, oldP), listOf(root), RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)).evaluate().verdict
        assertEquals(
            setOf(Rule.DISTRUST_CONDITION, Rule.DISTRUST_CONDITION_UNCHECKED),
            assertIs<Verdict.Rejected>(v).firedRules,
        )
    }

    @Test
    fun `a preload path reported for an allowed hit beside an anchor path out of date is unchecked`() {
        val old = cw.expired { cw.cross(i, root) }
        val x = cw.ca("X", cw.root("Not held"))
        val toPreload = cw.cross(i, x)
        val policy =
            RevoktPolicy.DEFAULT
                .distrusting(P256_LEAF)
                .newBuilder()
                .rule(Rule.ONECRL, Outcome.ALLOW)
                .build()
        val presented = listOf(leaf, old, toPreload)
        val e =
            cw
                .run(presented, listOf(root), policy, preload = listOf(x), snapshot = listed(toPreload))
                .evaluate(keepAnswers = true)
        assertEquals(TerminalKind.PRELOAD, e.detail().terminalKind)
        for (v in listOf(e.verdict, assertNotNull(e.shadow(policy.form)))) {
            assertEquals(
                setOf(Rule.ONECRL, Rule.DISTRUST_CONDITION_UNCHECKED),
                assertIs<Verdict.Rejected>(v).firedRules,
            )
        }
    }

    @Test
    fun `an unreadable certificate is unchecked, and one with an unreadable key a hit, where one can be distrusted`() {
        val certs = listOf(leaf, i, root).map { MatchKeys.of(WalkerCerts.parse(it.der)) as PathMatchCertificate }
        val origins = cw.origins(listOf(root))
        for (index in certs.indices) {
            for (hidden in listOf(null, Unread(certs[index]))) {
                val path = FoundPath(certs.mapIndexed { n, c -> if (n == index) hidden else c }, TerminalKind.ANCHOR)

                fun spared(condition: DistrustCondition): Boolean {
                    val tester = PathTester(PathRules(emptyMap(), condition, origins))
                    val clean = tester.add(path)
                    val result = tester.result()
                    assertEquals(null, result.failure, "no L1/L2 dataset was asked")
                    assertEquals(clean || hidden != null, result.conditionTested)
                    assertEquals(
                        if (clean ||
                            hidden == null
                        ) {
                            emptySet()
                        } else {
                            setOf(Rule.DISTRUST_CONDITION)
                        },
                        result.rules,
                    )
                    return clean
                }
                assertEquals(false, spared(P256_ANYWHERE), "$index")
                assertEquals(index == 0, spared(P256_ISSUERS), "$index")
                assertEquals(index != 0, spared(P256_LEAF), "$index")
            }
        }
    }

    @Test
    fun `a hit whose path is taken away afterwards stands, off any path, beside DISTRUST_CONDITION_UNCHECKED`() {
        // B177's chain: the walk ends at P, a preload certificate, because Q above it is not strict DER; past Q the
        // path ends at another preload certificate.
        val g = cw.w.cert("G", cw.w.name("G"), cw.w.name("Gone"))
        val strictQ = cw.ca("Q", g)
        val p = cw.ca("P", strictQ, cw.p256())
        val under = cw.leaf(p)
        val algorithm = TestDer.seq(TestDer.oid(SymOids.SIGNATURE), TestDer.bytes(0x05, 0x81, 0x00))
        val q = cw.w.withOuterAlgorithm(strictQ, algorithm)

        fun evaluated(
            vararg listed: FixtureCert,
            condition: DistrustCondition = P256_ISSUERS,
        ): Verdict =
            cw
                .run(
                    listOf(under, q),
                    listOf(root),
                    RevoktPolicy.DEFAULT.distrusting(condition),
                    preload = listOf(p, g),
                    snapshot = listed(*listed),
                ).evaluate()
                .verdict
        val before = assertIs<Verdict.Rejected>(evaluated())
        assertEquals(PathStatus.FOUND, before.path.status)
        assertEquals(setOf(Rule.DISTRUST_CONDITION, Rule.DISTRUST_CONDITION_UNCHECKED), before.firedRules)
        assertEquals(listOf(distrusted(p, isIssuer = true, restedOnUnknown = true)), distrusted(before))
        val v = assertIs<Verdict.Rejected>(evaluated(q))
        assertEquals(PathStatus.NOT_DER, v.path.status)
        assertEquals(setOf(Rule.NOT_DER, Rule.DISTRUST_CONDITION, Rule.DISTRUST_CONDITION_UNCHECKED), v.firedRules)
        assertEquals(
            listOf(distrusted(p, isIssuer = true, onReportedPath = false, restedOnUnknown = true)),
            distrusted(v),
        )
        // A condition whose test of the first path was complete is unchecked too once that path is gone.
        assertEquals(emptySet(), evaluated(condition = P256_LEAF).firedRules)
        assertEquals(
            setOf(Rule.NOT_DER, Rule.DISTRUST_CONDITION_UNCHECKED),
            evaluated(q, condition = P256_LEAF).firedRules,
        )
    }

    @Test
    fun `a condition is asked where CRLite answers REVOKED, and both rules fire`() {
        val engine = StubEngine.always(CrliteQueryResult.REVOKED)
        val p = cw.ca("P-256 CA", root, cw.p256())
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)
        val v = cw.run(listOf(cw.leaf(p), p), listOf(root), policy, engine = engine).evaluate().verdict
        assertEquals(setOf(Rule.REVOKED, Rule.DISTRUST_CONDITION), v.firedRules)
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(v).rejectingRule, "precedence")
        assertEquals(listOf(distrusted(p, isIssuer = true)), distrusted(v))
    }

    private class Unread(
        cert: PathMatchCertificate,
    ) : PathMatchCertificate by cert {
        override val algorithm = null
    }
}
