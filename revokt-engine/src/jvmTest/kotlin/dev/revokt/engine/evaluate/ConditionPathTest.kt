// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.DistrustCondition
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.Conditions.P256_ANYWHERE
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.evaluate.Conditions.P256_LEAF
import dev.revokt.engine.evaluate.Conditions.P256_LEAF_SYSTEM
import dev.revokt.engine.walker.AnchorOrigins
import dev.revokt.engine.walker.MatchKeys
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.RewalkEnd
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureCert
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `DISTRUST_CONDITION` (spec §4.1 "On a path", §4 "Path aggregation"): which certificates a condition distrusts on which path,
 * which path it leaves reported, and that a server cannot choose its way past it.
 */
class ConditionPathTest {
    private val cw = ConditionWorld()
    private val presets = listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)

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
        assertEquals(hashes(*path), detail().reportedPathSha256s)
        return verdict
    }

    @Suppress("NestedBlockDepth") // One table, asked under each condition and preset.
    @Test
    fun `a P-256 key is distrusted by its place on the path and its root's origin`() {
        /** Key by position, leaf first; whether the root is added; what each condition distrusts. */
        class Row(
            val name: String,
            val p256: Set<Int>,
            val added: Boolean,
            val issuers: Set<Int>,
            val anywhere: Set<Int>,
        )
        val rows =
            listOf(
                Row("intermediate, system root", setOf(1), false, setOf(1), setOf(1)),
                Row("system root", setOf(2), false, setOf(2), setOf(2)),
                Row("intermediate, added root", setOf(1), true, setOf(), setOf(1)),
                Row("leaf", setOf(0), false, setOf(), setOf(0)),
                Row("all three", setOf(0, 1, 2), false, setOf(1, 2), setOf(0, 1, 2)),
                Row("none", setOf(), false, setOf(), setOf()),
            )
        for (row in rows) {
            fun key(i: Int) = if (i in row.p256) cw.p256() else cw.w.key()
            val root = cw.root("Root ${row.name}", key(2))
            val i = cw.ca("I ${row.name}", root, key(1))
            val leaf = if (0 in row.p256) cw.p256Leaf(i) else cw.leaf(i)
            val path = listOf(leaf, i, root)
            for ((condition, hit) in listOf(P256_ISSUERS to row.issuers, P256_ANYWHERE to row.anywhere)) {
                for (preset in presets) {
                    val policy = preset.distrusting(condition)
                    val at = "${row.name}, $condition"
                    val added = if (row.added) listOf(root) else emptyList()
                    val e = cw.run(listOf(leaf, i), listOf(root), policy, added).evaluate()
                    if (hit.isEmpty()) {
                        assertEquals(emptySet(), assertIs<Verdict.Accepted>(e.verdict, at).firedRules, at)
                    } else {
                        e.rejectedBy(Rule.DISTRUST_CONDITION, at = at)
                    }
                    assertEquals(hit.map { distrusted(path[it], it > 0) }, distrusted(e.verdict), at)
                }
            }
        }
    }

    @Test
    fun `an ALLOW outcome keeps the rule and the finding, and the presets have no condition`() {
        val root = cw.root("Root", cw.p256())
        val i = cw.ca("I", root)
        val leaf = cw.leaf(i)
        val allowing =
            RevoktPolicy.DEFAULT
                .distrusting(P256_ISSUERS)
                .newBuilder()
                .rule(Rule.DISTRUST_CONDITION, Outcome.ALLOW)
                .build()
        val v = cw.run(listOf(leaf, i), listOf(root), allowing).evaluate().verdict
        assertEquals(setOf(Rule.DISTRUST_CONDITION), assertIs<Verdict.Accepted>(v).firedRules)
        assertEquals(listOf(distrusted(root, true)), distrusted(v))
        for (preset in presets) {
            assertNull(preset.distrustCondition)
            cw.run(listOf(leaf, i), listOf(root), preset).evaluate().accepted(leaf, i, root)
        }
    }

    @Test
    fun `a clean path past the distrusted one is reported, and the hit is kept off it`() {
        val a = cw.root("A", cw.p256())
        val b = cw.root("B")
        val i = cw.ca("I", a)
        val iB = cw.cross(i, b)
        val leaf = cw.leaf(i)
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ANYWHERE)
        val e = cw.run(listOf(leaf, i, iB), listOf(a, b), policy).evaluate()
        val v = e.accepted(leaf, iB, b)
        assertEquals(listOf(distrusted(a, isIssuer = true, onReportedPath = false)), distrusted(v))
        assertEquals(RewalkEnd.COMPLETE, e.detail().rewalkEnd)
        // With both roots P-256 the first path stands.
        val b2 = cw.root("B2", cw.p256())
        val i2 = cw.cross(i, b2)
        val both = cw.run(listOf(leaf, i, i2), listOf(a, b2), policy).evaluate()
        both.rejectedBy(Rule.DISTRUST_CONDITION)
        assertEquals(hashes(leaf, i, a), both.detail().reportedPathSha256s)
        assertEquals(
            listOf(distrusted(a, true), distrusted(b2, isIssuer = true, onReportedPath = false)),
            distrusted(both.verdict),
        )
    }

    @Test
    fun `an intermediate shared by a system and an added root is distrusted on the system root's path only`() {
        val system = cw.root("System")
        val own = cw.root("Own")
        val i = cw.ca("I", system, cw.p256())
        val iOwn = cw.cross(i, own)
        val leaf = cw.leaf(i)
        val anchors = listOf(system, own)
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)

        fun evaluated(origins: AnchorOrigins) =
            cw.run(listOf(leaf, i, iOwn), anchors, policy, origins = origins).evaluate()
        val v = evaluated(cw.origins(anchors, listOf(own))).accepted(leaf, iOwn, own)
        assertEquals(listOf(distrusted(i, isIssuer = true, onReportedPath = false)), distrusted(v))
        // The same P-256 issuer's certificate itself on two paths: one finding, and its answer is the reported path's.
        val top = cw.ca("Top", system)
        val topOwn = cw.cross(top, own)
        val j = cw.ca("J", top, cw.p256())
        val leafJ = cw.leaf(j)
        val shared = cw.run(listOf(leafJ, j, top, topOwn), anchors, policy, listOf(own)).evaluate()
        val sharedV = shared.accepted(leafJ, j, topOwn, own)
        assertEquals(listOf(distrusted(j, isIssuer = true, onReportedPath = false)), distrusted(sharedV))
        // Where the platform ships both, says nothing, or could not read every root, no path is clean.
        for (origins in listOf(
            cw.origins(anchors),
            AnchorOrigins.NONE,
            cw.origins(anchors, listOf(own), complete = false),
        )) {
            evaluated(origins).rejectedBy(Rule.DISTRUST_CONDITION, at = "$origins")
        }
    }

    @Test
    fun `a leaf distrusted under every root ends the search, one distrusted under some does not`() {
        val a = cw.root("A")
        val own = cw.root("Own")
        val i = cw.ca("I", a)
        val iOwn = cw.cross(i, own)
        val leaf = cw.p256Leaf(i)
        val presented = listOf(leaf, i, iOwn)
        for (condition in listOf(P256_ANYWHERE, P256_LEAF)) {
            val e =
                cw.run(presented, listOf(a, own), RevoktPolicy.DEFAULT.distrusting(condition), listOf(own)).evaluate()
            e.rejectedBy(Rule.DISTRUST_CONDITION)
            assertNull(e.detail().rewalkEnd, "$condition")
        }
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_LEAF_SYSTEM)
        val v = cw.run(presented, listOf(a, own), policy, listOf(own)).evaluate().accepted(leaf, iOwn, own)
        assertEquals(listOf(distrusted(leaf, isIssuer = false, onReportedPath = false)), distrusted(v))
        cw.run(presented, listOf(a, own), policy).evaluate().rejectedBy(Rule.DISTRUST_CONDITION)
    }

    @Test
    fun `a blocked key is distrusted wherever it is on a path, in every certificate of it`() {
        val a = cw.root("A")
        val b = cw.root("B")
        val i = cw.ca("I", a)
        val iB = cw.cross(i, b)
        val leaf = cw.leaf(i)
        val presented = listOf(leaf, i, iB)

        fun evaluated(vararg blocked: FixtureCert) =
            cw.run(presented, listOf(a, b), RevoktPolicy.DEFAULT.distrusting(Conditions.blocking(*blocked))).evaluate()

        fun hits(e: Evaluated) = distrusted(e.verdict).map { it.certSha256.toByteString() }
        // The intermediate's key is in both its certificates; a root's is on one path alone.
        val issuer = evaluated(i)
        issuer.rejectedBy(Rule.DISTRUST_CONDITION)
        assertEquals(listOf(i.bytesHash, iB.bytesHash), hits(issuer))
        val end = evaluated(leaf)
        end.rejectedBy(Rule.DISTRUST_CONDITION)
        assertNull(end.detail().rewalkEnd, "the leaf is on every path")
        evaluated(a, b).rejectedBy(Rule.DISTRUST_CONDITION)
        val lifted = evaluated(a)
        lifted.accepted(leaf, iB, b)
        assertEquals(listOf(a.bytesHash), hits(lifted))
        evaluated(cw.root("C")).accepted(leaf, i, a)
    }

    @Test
    fun `a leaf that is itself an anchor is asked about as a leaf`() {
        val self = cw.p256SelfIssued()

        fun evaluated(condition: DistrustCondition) =
            cw.run(listOf(self), listOf(self), RevoktPolicy.DEFAULT.distrusting(condition)).evaluate()
        evaluated(P256_ISSUERS).accepted(self)
        val v = evaluated(P256_LEAF).rejectedBy(Rule.DISTRUST_CONDITION)
        assertEquals(listOf(distrusted(self, isIssuer = false)), distrusted(v))
    }

    @Test
    fun `an expired certificate does not lead past a distrusted one`() {
        val a = cw.root("A")
        val b = cw.root("B")
        val i = cw.ca("I", a)
        val p = cw.ca("P", a, cw.p256())
        // I also under P, which is what the platform validated; and an expired one under B, which it would refuse.
        val iP = cw.cross(i, p)
        val old = cw.expired { cw.cross(i, b) }
        val leaf = cw.leaf(i)
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)
        for (presented in listOf(listOf(leaf, old, iP, p), listOf(leaf, iP, p, old))) {
            val e = cw.run(presented, listOf(a, b), policy).evaluate()
            e.rejectedBy(Rule.DISTRUST_CONDITION)
            assertEquals(hashes(leaf, iP, p, a), e.detail().reportedPathSha256s, "the path in date")
        }
        // Without the condition the same chain passes, by the path in date.
        cw
            .run(listOf(leaf, old, iP, p), listOf(a, b), RevoktPolicy.DEFAULT, snapshot = listed())
            .evaluate()
            .accepted(leaf, iP, p, a)
    }

    @Test
    fun `decoys that spend the search's budget leave the hit`() {
        val a = cw.root("A", cw.p256())
        val b = cw.root("B")
        val i = cw.ca("I", a)
        val leaf = cw.leaf(i)
        val decoys = List(300) { cw.w.cert("J$it", i.subject, cw.w.name("Nobody $it")) }
        val f = cw.fixture(listOf(leaf, i) + decoys + cw.cross(i, b), listOf(a, b))
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)
        val e =
            Run(f.presented, policy, layers(), origins = cw.origins(listOf(a, b))) { WalkerHarness.decide(f, null) }
                .evaluate()
        e.rejectedBy(Rule.DISTRUST_CONDITION)
        assertEquals(RewalkEnd.BUDGET, e.detail().rewalkEnd)
        assertEquals(PathStatus.FOUND, e.verdict.path.status)
        assertTrue(decoys.size > RevoktLimits.MAX_EXPLORED)
    }

    @Test
    fun `a certificate that is on no path neither fires nor clears the rule`() {
        val a = cw.root("A")
        val i = cw.ca("I", a)
        val leaf = cw.leaf(i)
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ANYWHERE)
        val spare = cw.ca("Spare", a, cw.p256())
        cw.run(listOf(leaf, spare, i), listOf(a), policy).evaluate().accepted(leaf, i, a)
        val p = cw.ca("P", a, cw.p256())
        val under = cw.leaf(p)
        cw.run(listOf(under, i, p, spare), listOf(a), policy).evaluate().rejectedBy(Rule.DISTRUST_CONDITION)
    }

    @Test
    fun `OneCRL and the condition each fire on the reported path, and a path either hits is not clean`() {
        val a = cw.root("A", cw.p256())
        val b = cw.root("B")
        val i = cw.ca("I", a)
        val iB = cw.cross(i, b)
        val leaf = cw.leaf(i)
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)
        // A's path is distrusted and B's is listed: A's stands, and OneCRL's hit elsewhere fires nothing.
        val split = cw.run(listOf(leaf, i, iB), listOf(a, b), policy, snapshot = listed(iB)).evaluate()
        split.rejectedBy(Rule.DISTRUST_CONDITION)
        assertEquals(listOf(hit(Rule.ONECRL, iB, false)), hits(split.verdict))
        // Both on one path: both fire, OneCRL first.
        cw
            .run(listOf(leaf, i), listOf(a, b), policy, snapshot = listed(i))
            .evaluate()
            .rejectedBy(Rule.ONECRL, Rule.DISTRUST_CONDITION)
        // A listed leaf is on every path, so nothing is searched.
        val leafListed = cw.run(listOf(leaf, i, iB), listOf(a, b), policy, snapshot = listed(leaf)).evaluate()
        leafListed.rejectedBy(Rule.ONECRL, Rule.DISTRUST_CONDITION)
        assertNull(leafListed.detail().rewalkEnd)
    }

    @Test
    fun `CRLite is asked about the issuer key of a path the condition set aside`() {
        val a = cw.root("A", cw.p256())
        val b = cw.root("B")
        val first = cw.ca("I", a)
        val second = cw.w.cert("I2", first.subject, b.subject, cw.w.key(), b.key)
        val leaf = cw.leaf(first)
        cw.w.verifies(leaf, second.key)
        val engine =
            StubEngine { if (it == first.keyHash) CrliteQueryResult.REVOKED else CrliteQueryResult.NOT_REVOKED }
        val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)
        val e = cw.run(listOf(leaf, first, second), listOf(a, b), policy, engine = engine).evaluate()
        e.rejectedBy(Rule.REVOKED)
        assertEquals(hashes(leaf, second, b), e.detail().reportedPathSha256s)
        assertEquals(listOf(second.keyHash, first.keyHash), keys(e.verdict))
    }

    @Test
    fun `an exemption by anchor lifts DISTRUST_CONDITION on a path in date and sees no anchor on one that is not`() {
        val a = cw.root("A", cw.p256())
        val i = cw.ca("I", a)
        val leaf = cw.leaf(i)
        val seen = ArrayList<Boolean>()
        val anchored = Exemption.anchorCertIn(listOf(a.bytesHash.toByteArray()))
        val policy =
            RevoktPolicy.DEFAULT
                .distrusting(P256_ISSUERS)
                .newBuilder()
                .exempt(
                    Rule.DISTRUST_CONDITION,
                ) { c -> anchored.isExempt(c).also { seen += c.path.anchorCertSha256 != null } }
                .build()
        val v = cw.run(listOf(leaf, i), listOf(a), policy).evaluate().verdict
        assertEquals(setOf(Rule.DISTRUST_CONDITION), assertIs<Verdict.Accepted>(v).firedRules)
        assertEquals(listOf(Rule.DISTRUST_CONDITION), v.findings.filterIsInstance<Finding.Exempted>().map { it.rule })
        val old = cw.expired { cw.cross(i, a) }
        // Its own unchecked rule fires beside it; allowed here, so the exemption alone decides.
        val lenient = policy.newBuilder().rule(Rule.DISTRUST_CONDITION_UNCHECKED, Outcome.ALLOW).build()
        cw
            .run(
                listOf(leaf, old),
                listOf(a),
                lenient,
            ).evaluate()
            .rejectedBy(Rule.DISTRUST_CONDITION, Rule.DISTRUST_CONDITION_UNCHECKED)
        assertEquals(listOf(true, false), seen)
        // exemptAnchors covers no evidence rule.
        val anchors = RevoktPolicy.STRICT.newBuilder().exemptAnchors(listOf(a.bytesHash.toByteArray()))
        cw
            .run(listOf(leaf, i), listOf(a), anchors.distrustWhen(P256_ISSUERS).build())
            .evaluate()
            .rejectedBy(Rule.DISTRUST_CONDITION)
    }

    @Test
    fun `between passing paths the one tested in full is reported, and an untested one before a listed one`() {
        val a = cw.root("A")
        val b = cw.root("B")
        val i = cw.ca("I", a)
        val iB = cw.cross(i, b)
        val leaf = cw.leaf(i)
        val origins = cw.origins(listOf(a, b))
        val unplaced = FoundPath(listOf(leaf, i, a).map(::of), TerminalKind.ANCHOR) { false }
        val clean = FoundPath(listOf(leaf, iB, b).map(::of), TerminalKind.ANCHOR)

        fun result(
            vararg paths: FoundPath,
            lists: List<FixtureCert> = emptyList(),
        ): PathLayerResult {
            val tester = PathTester(PathRules(listed(*lists.toTypedArray()).pathEvidence, P256_ISSUERS, origins))
            paths.forEach(tester::add)
            if (paths.first() === unplaced) assertTrue(tester.worthSearching, "another path may have its root")
            return tester.result()
        }
        for ((n, r) in listOf(result(unplaced, clean), result(clean, unplaced)).withIndex()) {
            assertEquals(1 - n, r.reported)
            assertTrue(r.conditionTested)
            assertEquals(emptySet(), r.rules)
        }
        val beside = result(unplaced, clean, lists = listOf(iB))
        assertEquals(0, beside.reported, "never pushed to a path OneCRL lists")
        assertEquals(emptySet(), beside.rules)
        assertTrue(!beside.conditionTested)
    }

    @Test
    fun `a certificate whose key cannot be read is a hit wherever some key would be, and another path lifts it`() {
        val a = cw.unreadRoot("A")
        val b = cw.root("B")
        val i = cw.ca("I", b)
        val under = cw.unreadSigned(cw.cross(i, a))
        val leaf = cw.leaf(i)

        fun evaluated(
            condition: DistrustCondition,
            vararg presented: FixtureCert,
        ) = cw.run(listOf(leaf) + presented, listOf(a, b), RevoktPolicy.DEFAULT.distrusting(condition)).evaluate()
        val hit = distrusted(a, isIssuer = true, key = null, restedOnUnknown = true)
        for (condition in listOf(P256_ISSUERS, P256_ANYWHERE)) {
            val alone = evaluated(condition, under)
            alone.rejectedBy(Rule.DISTRUST_CONDITION)
            assertEquals(listOf(hit), distrusted(alone.verdict), "the finding names the certificate")
            val lifted = evaluated(condition, under, i)
            lifted.accepted(leaf, i, b)
            assertEquals(listOf(false), distrusted(lifted.verdict).map { it.onReportedPath })
        }
        // The hash is of the bytes, so it is known where the algorithm is not.
        evaluated(P256_LEAF, under).accepted(leaf, under, a)
        evaluated(Conditions.blocking(b), under).accepted(leaf, under, a)
    }

    @Test
    fun `restedOnUnknown says whether the reported path's answer needed an unknown value`() {
        val a = cw.root("A")
        val p = cw.ca("P", a, cw.p256())
        val leaf = cw.leaf(p)

        fun rested(
            condition: DistrustCondition,
            origins: AnchorOrigins,
        ) = distrusted(
            cw
                .run(listOf(leaf, p), listOf(a), RevoktPolicy.DEFAULT.distrusting(condition), origins = origins)
                .evaluate()
                .verdict,
        ).map { it.restedOnUnknown }
        assertEquals(listOf(false), rested(P256_ISSUERS, cw.origins(listOf(a))))
        assertEquals(listOf(true), rested(P256_ISSUERS, AnchorOrigins.NONE))
        assertEquals(listOf(false), rested(P256_ANYWHERE, AnchorOrigins.NONE), "whatever the root is")
        // The same certificate on two paths: the reported one's answer, not the first's.
        val origins = cw.origins(listOf(a))
        val known = FoundPath(listOf(leaf, p, a).map(::of), TerminalKind.ANCHOR)
        val open = FoundPath(listOf(leaf, p, a).map(::of), TerminalKind.ANCHOR, inDate = false) { false }
        val tester = PathTester(PathRules(emptyMap(), P256_ISSUERS, origins))
        listOf(open, known).forEach(tester::add)
        val result = tester.result()
        assertEquals(1, result.reported)
        assertEquals(listOf(false), result.distrusted.map { it.restedOnUnknown })
    }

    private fun of(c: FixtureCert): PathMatchCertificate = MatchKeys.of(WalkerCerts.parse(c.der))
}
