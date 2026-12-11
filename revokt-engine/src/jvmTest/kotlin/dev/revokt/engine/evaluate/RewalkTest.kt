// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.KeyabilityClause
import dev.revokt.NoIssuerReason
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.K6_VALIDITY
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.RewalkEnd
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.fixture
import dev.revokt.engine.walker.keyHash
import dev.revokt.engine.walker.lruMap
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureWorld
import dev.revokt.testing.Honest
import dev.revokt.testing.SymVerifier
import dev.revokt.testing.WalkerRowsAs
import okio.ByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The re-walk (onecrl.md §4 "The re-walk", spec §4 "Path aggregation"): fixtures (pl2), (pl5) to (pl7), (pl9) and
 * (y3), walker (f)'s M2 half, and a leaf outside the keyability profile walked for L1/L2, (pu1) to (pu3) (§5.1 step 3,
 * B139). Every dataset is a fake [PathEvidence] that lists certificates by DER hash.
 */
@OptIn(RevoktTestingApi::class)
class RewalkTest {
    /** A fake dataset that hits each of [listed], by DER hash, with record id "rec". */
    private fun listing(vararg listed: FixtureCert): PathEvidence {
        val hashes = listed.map { it.bytesHash }.toSet()
        return PathEvidence { path, i ->
            if (requireNotNull(path[i]).bytesHash in
                hashes
            ) {
                listOf("rec")
            } else {
                emptyList()
            }
        }
    }

    /** A snapshot with a CRLite generation and one generation per L1/L2 dataset given. */
    private fun layers(vararg evidence: Pair<Dataset, PathEvidence>): GenerationSnapshot =
        GenerationSnapshot(
            EPOCH,
            mapOf(Dataset.CRLITE to generation()) +
                evidence.map { (dataset, e) -> dataset to generation().copy(pathEvidence = e) },
            StubEngine.COVERAGE_END,
        )

    private fun onecrl(vararg listed: FixtureCert) = layers(Dataset.ONECRL to listing(*listed))

    private fun hits(v: Verdict): List<Finding.PathHit> = v.findings.filterIsInstance<Finding.PathHit>()

    private fun hit(
        rule: Rule,
        c: FixtureCert,
        onReportedPath: Boolean,
    ): Finding.PathHit =
        Finding.PathHit
            .Builder()
            .rule(rule)
            .dataset(Dataset.valueOf(rule.name))
            .certSha256(c.bytesHash.toByteArray())
            .onReportedPath(onReportedPath)
            .recordId(if (rule == Rule.ONECRL) "rec" else null)
            .build()

    private fun hashes(vararg certs: FixtureCert): List<ByteString> = certs.map { it.bytesHash }

    private fun keys(v: Verdict): List<ByteString> = v.path.issuerSpkiSha256s.map { ByteString.of(*it) }

    private fun Evaluated.detail(): PathDetail = requireNotNull(decision) { "no decision" }.detail

    /** [h]'s leaf, whose issuer has a second certificate, under the same key, issued by anchor B. */
    private class CrossSigned(
        val h: Honest = Honest(),
    ) {
        val b: FixtureCert = h.w.root("B", "Root B")
        val iB: FixtureCert =
            h.w.cert("I_B", h.intermediate.subject, b.subject, key = h.intermediate.key, signer = b.key)

        fun fixture(
            vararg extra: FixtureCert,
            presented: List<FixtureCert> = listOf(h.leaf, h.intermediate) + extra + iB,
        ): WalkerFixture = h.w.fixture("pl2", "", presented, listOf(h.root, b), ExpectedWalk.found(h.path))
    }

    /** [f] decided by the walker-only harness, with no `MAX_PRESENTED` cut and the fallback disabled. */
    private fun harness(
        f: WalkerFixture,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        snapshot: GenerationSnapshot,
        engine: StubEngine = StubEngine.always(CrliteQueryResult.NOT_REVOKED),
    ): Run = Run(f.presented, policy, snapshot, engine) { WalkerHarness.decide(f, null) }

    @Test
    fun `walker (pl2) the re-walk finds the clean certificate under anchor B, the hit kept off the reported path`() {
        val c = CrossSigned()
        val evaluated = Run.of(c.fixture(), snapshot = onecrl(c.h.intermediate)).evaluate()
        val v = evaluated.verdict
        assertIs<Verdict.Accepted>(v)
        assertEquals(emptySet(), v.rules)
        assertEquals(c.b.bytesHash, ByteString.of(*v.path.anchorSha256!!), "Verdict.path is the clean path")
        assertEquals(listOf(hit(Rule.ONECRL, c.h.intermediate, false)), hits(v))
        val detail = evaluated.detail()
        assertEquals(RewalkEnd.COMPLETE, detail.rewalkEnd)
        assertEquals(2, detail.pathsFound, "the first walk's path, yielded again, counts once")
        assertEquals(hashes(c.h.leaf, c.iB, c.b), detail.reportedPathSha256s)
        assertEquals(TerminalKind.ANCHOR, detail.terminalKind)
        assertEquals(listOf(c.h.intermediate.keyHash), keys(v), "one key for both certificates of I")
        assertEquals(ChainSource.RECONSTRUCTED, v.path.source)
    }

    @Test
    fun `walker (f) a cross-signed chain gives both paths when the first hits and the second is clean`() {
        // The walk stops at its first path, under R (store anchors first, then presented order); the re-walk yields it
        // again, then the path under B, and stops there. With no hit there is no re-walk and the first path stands.
        val c = CrossSigned()
        val clean = Run.of(c.fixture(), snapshot = onecrl()).evaluate()
        assertNull(clean.detail().rewalkEnd, "no hit, no re-walk")
        assertEquals(1, clean.detail().pathsFound)
        assertEquals(c.h.root.bytesHash, ByteString.of(*clean.verdict.path.anchorSha256!!))
        val hit = Run.of(c.fixture(), snapshot = onecrl(c.h.root)).evaluate()
        assertIs<Verdict.Accepted>(hit.verdict)
        assertEquals(2, hit.detail().pathsFound)
        assertEquals(hashes(c.h.leaf, c.iB, c.b), hit.detail().reportedPathSha256s)
    }

    @Test
    fun `walker (pl2) every path hit rejects with the first path reported, the re-walk complete`() {
        val c = CrossSigned()
        val evaluated = Run.of(c.fixture(), snapshot = onecrl(c.h.root, c.b)).evaluate()
        val v = evaluated.verdict
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rule)
        assertEquals(c.h.root.bytesHash, ByteString.of(*v.path.anchorSha256!!), "the first path with a hit")
        assertEquals(listOf(hit(Rule.ONECRL, c.h.root, true), hit(Rule.ONECRL, c.b, false)), hits(v))
        assertEquals(RewalkEnd.COMPLETE, evaluated.detail().rewalkEnd)
        assertEquals(2, evaluated.detail().pathsFound)
    }

    @Test
    fun `walker (pl4) a hit on the leaf runs no re-walk`() {
        val c = CrossSigned()
        val evaluated = Run.of(c.fixture(), snapshot = onecrl(c.h.leaf)).evaluate()
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(evaluated.verdict).rule)
        assertNull(evaluated.detail().rewalkEnd)
        assertEquals(1, evaluated.detail().pathsFound)
    }

    @Test
    fun `walker (pl5) a PLATFORM chain with a listed intermediate and a clean alternative is MIXED and accepted`() {
        val c = CrossSigned()
        val f = c.fixture()
        val platform = c.h.path.map { it.der }

        fun decideStepFour(presented: List<ByteArray> = f.presented): (Long) -> PathDecision =
            { now ->
                val sym = SymVerifier(f.ok, f.unsupported)
                decide(
                    presented,
                    CandidateIndex(f.snapshot),
                    WalkerHarness.snapshot(f.snapshot),
                    DecideContext(
                        sym,
                        sym.unsupportedOids(),
                        lruMap(RevoktLimits.CROSS_CALL_MEMO_ENTRIES),
                        null,
                        now,
                        platformOnly = true,
                        stepFour = StepFour("h.test", PlatformPaths { platform }),
                    ),
                )
            }
        val evaluated = Run(f.presented, snapshot = onecrl(c.h.intermediate), decide = decideStepFour()).evaluate()
        val v = evaluated.verdict
        assertIs<Verdict.Accepted>(v)
        assertEquals(ChainSource.MIXED, v.path.source)
        assertEquals(c.b.bytesHash, ByteString.of(*v.path.anchorSha256!!))
        assertEquals(2, evaluated.detail().pathsFound, "the walk's copy of the platform path counts once")
        // Without a hit the platform chain stands alone.
        val alone = Run(f.presented, snapshot = onecrl(), decide = decideStepFour()).evaluate()
        assertEquals(ChainSource.PLATFORM, alone.verdict.path.source)
        assertNull(alone.detail().rewalkEnd)
        // Every path hit: still MIXED, since the walk found I_B's path besides the platform's.
        val both = Run(f.presented, snapshot = onecrl(c.h.intermediate, c.iB), decide = decideStepFour()).evaluate()
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(both.verdict).rule)
        assertEquals(ChainSource.MIXED, both.verdict.path.source)
        // A re-walk that finds only the platform's path again leaves the source PLATFORM: no path came from the walk.
        val presented = listOf(c.h.leaf.der, c.h.intermediate.der)
        val again = Run(presented, snapshot = onecrl(c.h.intermediate), decide = decideStepFour(presented)).evaluate()
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(again.verdict).rule)
        assertEquals(ChainSource.PLATFORM, again.verdict.path.source)
        assertEquals(RewalkEnd.COMPLETE, again.detail().rewalkEnd)
        assertEquals(1, again.detail().pathsFound)
    }

    @Test
    fun `walker (pl6) decoys that spend the re-walk's budget leave the hit path, never PATH_BUDGET_EXCEEDED`() {
        val c = CrossSigned()
        val decoys = c.h.junk(300)
        val f = c.fixture(*decoys.toTypedArray())
        val evaluated = harness(f, snapshot = onecrl(c.h.intermediate)).evaluate()
        val v = evaluated.verdict
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rule)
        assertEquals(PathStatus.FOUND, v.path.status, "a spent re-walk never demotes the first walk's Found")
        assertTrue(Rule.PATH_BUDGET_EXCEEDED !in v.rules)
        val detail = evaluated.detail()
        assertEquals(RewalkEnd.BUDGET, detail.rewalkEnd)
        assertEquals(1, detail.pathsFound)
        assertEquals(hashes(c.h.leaf, c.h.intermediate, c.h.root), detail.reportedPathSha256s)
        assertEquals(2, detail.walkStats.candidatesExplored, "the first walk's counters")
        // With the clean alternative among the first MAX_EXPLORED - 2 candidates of the leaf it is found.
        val near = c.fixture(*c.h.junk(RevoktLimits.MAX_EXPLORED - 4).toTypedArray())
        val reached = harness(near, snapshot = onecrl(c.h.intermediate)).evaluate()
        assertIs<Verdict.Accepted>(reached.verdict)
        assertEquals(RewalkEnd.COMPLETE, reached.detail().rewalkEnd)
    }

    /** (y3)'s world: I under listed anchor A, and I's certificate I_B in the preload under a retired root. */
    private class Retired(
        val h: Honest = Honest(),
        iBKey: Boolean = true,
    ) {
        val retiredRoot: FixtureCert = h.w.root("RR", "Retired Root")
        val iB: FixtureCert =
            h.w.cert(
                "I_B",
                h.intermediate.subject,
                retiredRoot.subject,
                key = if (iBKey) h.intermediate.key else h.w.key(),
                signer = retiredRoot.key,
            )

        init {
            if (!iBKey) h.w.verifies(h.leaf, iB.key)
        }

        fun fixture(): WalkerFixture =
            WalkerFixture(
                "y3",
                "",
                listOf(h.leaf.der, h.intermediate.der),
                listOf(h.root.der),
                h.w.ok,
                ExpectedWalk.found(h.path),
                preload = listOf(iB.der),
            )
    }

    @Test
    fun `walker (pl7) a clean PRELOAD path beside a hit ANCHOR path rejects`() {
        // (y3)'s shape with the hit on the intermediate on the ANCHOR path rather than on its anchor.
        val r = Retired()
        val evaluated = Run.of(r.fixture(), snapshot = onecrl(r.h.intermediate)).evaluate()
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(evaluated.verdict).rule)
        assertEquals(TerminalKind.ANCHOR, evaluated.detail().terminalKind)
        assertEquals(2, evaluated.detail().pathsFound)
    }

    @Test
    fun `walker (y3) a clean PRELOAD path is no clean alternative to a hit ANCHOR path`() {
        val r = Retired()
        val evaluated = Run.of(r.fixture(), snapshot = onecrl(r.h.root)).evaluate()
        val v = evaluated.verdict
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rule)
        assertEquals(hashes(r.h.leaf, r.h.intermediate, r.h.root), evaluated.detail().reportedPathSha256s)
        assertEquals(TerminalKind.ANCHOR, evaluated.detail().terminalKind)
        assertEquals(2, evaluated.detail().pathsFound, "the re-walk yields the PRELOAD path")
        assertEquals(RewalkEnd.COMPLETE, evaluated.detail().rewalkEnd)
        assertEquals(listOf(hit(Rule.ONECRL, r.h.root, true)), hits(v))
        assertEquals(listOf(r.h.intermediate.keyHash), keys(v))
    }

    @Test
    fun `every path the re-walk completes adds its key for L3, the reported path's first, each once`() {
        val r = Retired(iBKey = false)
        val engine = StubEngine { if (it == r.iB.keyHash) CrliteQueryResult.REVOKED else CrliteQueryResult.NOT_REVOKED }
        val evaluated = Run.of(r.fixture(), snapshot = onecrl(r.h.root), engine = engine).evaluate()
        val v = evaluated.verdict
        assertEquals(listOf(r.h.intermediate.keyHash, r.iB.keyHash), keys(v))
        assertEquals(keys(v), engine.queries.map { ByteString.of(*it.issuerSpkiHash) }, "step 7 queries each")
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(v).rule, "a PRELOAD path's key is queried for L3")
        assertEquals(setOf(Rule.REVOKED, Rule.ONECRL), v.rules)
    }

    /** (pl9)'s world: I's certificates I_n each under its own preload certificate P_n, under roots nowhere. */
    private class PreloadOnly(
        n: Int,
    ) {
        val h = Honest()
        val p: List<FixtureCert> =
            List(n) { i ->
                h.w.cert("P_${i + 1}", h.w.name("Preload ${i + 1}"), h.w.name("Gone ${i + 1}"))
            }
        val i: List<FixtureCert> =
            p.mapIndexed { k, pk ->
                h.w.cert("I_${k + 1}", h.intermediate.subject, pk.subject, key = h.intermediate.key, signer = pk.key)
            }

        fun fixture(): WalkerFixture =
            WalkerFixture(
                "pl9",
                "",
                (listOf(h.leaf) + i).map { it.der },
                listOf(h.root.der),
                h.w.ok,
                ExpectedWalk.found(listOf(h.leaf, i[0], p[0])),
                preload = p.map { it.der },
            )
    }

    @Test
    fun `walker (pl9) with no ANCHOR path the re-walk stops at the first clean PRELOAD path`() {
        val w = PreloadOnly(2)
        val evaluated = Run.of(w.fixture(), snapshot = onecrl(w.i[0])).evaluate()
        val v = evaluated.verdict
        assertIs<Verdict.Accepted>(v)
        assertEquals(emptySet(), v.rules)
        val detail = evaluated.detail()
        assertEquals(hashes(w.h.leaf, w.i[1], w.p[1]), detail.reportedPathSha256s)
        assertEquals(TerminalKind.PRELOAD, detail.terminalKind)
        assertNull(v.path.anchorSha256)
        assertEquals(RewalkEnd.COMPLETE, detail.rewalkEnd)
        assertEquals(2, detail.pathsFound)
        assertEquals(listOf(w.h.intermediate.keyHash), keys(v), "I's key once")
        // With I_2 listed too, the clean I_3 under P_3 after them is reported.
        val three = PreloadOnly(3)
        val later = Run.of(three.fixture(), snapshot = onecrl(three.i[0], three.i[1])).evaluate()
        assertIs<Verdict.Accepted>(later.verdict)
        assertEquals(hashes(three.h.leaf, three.i[2], three.p[2]), later.detail().reportedPathSha256s)
        assertEquals(3, later.detail().pathsFound)
        // Every PRELOAD path listed: ONECRL fires over the first.
        val all = Run.of(three.fixture(), snapshot = onecrl(*three.i.toTypedArray())).evaluate()
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(all.verdict).rule)
        assertEquals(hashes(three.h.leaf, three.i[0], three.p[0]), all.detail().reportedPathSha256s)
        assertEquals(3, all.detail().pathsFound)
        // Only I_1 listed among three: the re-walk stops at I_2's path and never completes I_3's.
        val stops = Run.of(three.fixture(), snapshot = onecrl(three.i[0])).evaluate()
        assertEquals(hashes(three.h.leaf, three.i[1], three.p[1]), stops.detail().reportedPathSha256s)
        assertEquals(2, stops.detail().pathsFound)
    }

    @Test
    fun `with an ANCHOR path found the re-walk goes past a clean PRELOAD path to a clean ANCHOR one`() {
        // leaf → I → R hits; then I_P under preload P (a clean PRELOAD path), then I_C under anchor C, clean.
        val h = Honest()
        val p = h.w.cert("P", h.w.name("Preload"), h.w.name("Gone"))
        val iP = h.w.cert("I_P", h.intermediate.subject, p.subject, key = h.intermediate.key, signer = p.key)
        val c = h.w.root("C", "Root C")
        val iC = h.w.cert("I_C", h.intermediate.subject, c.subject, key = h.intermediate.key, signer = c.key)
        val f =
            WalkerFixture(
                "past-preload",
                "",
                listOf(h.leaf, h.intermediate, iP, iC).map { it.der },
                listOf(h.root.der, c.der),
                h.w.ok,
                ExpectedWalk.found(h.path),
                preload = listOf(p.der),
            )
        val evaluated = Run.of(f, snapshot = onecrl(h.intermediate)).evaluate()
        assertIs<Verdict.Accepted>(evaluated.verdict)
        assertEquals(hashes(h.leaf, iC, c), evaluated.detail().reportedPathSha256s)
        assertEquals(3, evaluated.detail().pathsFound)
        assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, false)), hits(evaluated.verdict))
    }

    @Test
    fun `issuerSpkiSha256s holds the reported path's key first, then the others in the order found`() {
        // (pl2) with I_B under its own key: the reported path is the re-walk's, so its key leads.
        val h = Honest()
        val b = h.w.root("B", "Root B")
        val iB = h.w.cert("I_B", h.intermediate.subject, b.subject, signer = b.key)
        h.w.verifies(h.leaf, iB.key)
        val f =
            h.fixture(
                "pl2",
                "own key",
                listOf(h.leaf, h.intermediate, iB),
                ExpectedWalk.found(h.path),
                listOf(h.root, b),
            )
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val v = Run.of(f, snapshot = onecrl(h.intermediate), engine = engine).evaluate().verdict
        assertIs<Verdict.Accepted>(v)
        assertEquals(listOf(iB.keyHash, h.intermediate.keyHash), keys(v))
        assertEquals(keys(v), engine.queries.map { ByteString.of(*it.issuerSpkiHash) })
        assertEquals(iB.keyHash, ByteString.of(*assertNotNull(v.crlite).issuerSpkiSha256!!), "crlite: the first key's")
    }

    @Test
    fun `a PRELOAD path through nested preload certificates is never cut short to make a clean path`() {
        // leaf → I_1 → P_1 → Q, all preloaded but I_1, with Q listed: leaf → I_1 → P_1 is no second path (B143: the
        // path nearest the root), so no clean path is left and ONECRL fires.
        val w = PreloadOnly(1)
        val q = w.h.w.cert("Q", w.h.w.name("Gone 1"), w.h.w.name("Gone Q"))
        w.h.w.verifies(w.p[0], q.key)
        val f =
            WalkerFixture(
                "nested",
                "",
                listOf(w.h.leaf.der, w.i[0].der),
                listOf(w.h.root.der),
                w.h.w.ok,
                ExpectedWalk.found(listOf(w.h.leaf, w.i[0], w.p[0], q)),
                preload = listOf(w.p[0].der, q.der),
            )
        val evaluated = Run.of(f, snapshot = onecrl(q)).evaluate()
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(evaluated.verdict).rule)
        assertEquals(hashes(w.h.leaf, w.i[0], w.p[0], q), evaluated.detail().reportedPathSha256s)
        assertEquals(1, evaluated.detail().pathsFound)
        assertEquals(RewalkEnd.COMPLETE, evaluated.detail().rewalkEnd)
    }

    @Test
    fun `the re-walk shares the first walk's verification memo`() {
        // A decoy ahead of I is an INVALID exploration in the first walk; the re-walk explores it again from the memo.
        val c = CrossSigned()
        val decoy = c.h.junk(1).single()
        val f = c.fixture(presented = listOf(c.h.leaf, decoy, c.h.intermediate, c.iB))
        var calls = 0
        val decideCounting: (Long) -> PathDecision = {
            WalkerHarness.decide(f, null, harness = false) { inner ->
                object : dev.revokt.SignatureVerifier by inner {
                    override fun verify(
                        sigAlg: ByteArray,
                        spki: ByteArray,
                        message: ByteArray,
                        signature: ByteArray,
                    ) = inner.verify(sigAlg, spki, message, signature).also { calls++ }
                }
            }
        }
        Run(f.presented, snapshot = onecrl(c.h.intermediate), decide = decideCounting).evaluate()
        // The first walk: leaf/J (INVALID), leaf/I, I/R. The re-walk adds only I_B/B: leaf/J, leaf/I and I/R come
        // from the memo, and leaf/I_B is leaf/I's pair, I_B carrying I's key.
        assertEquals(4, calls)
    }

    /** A leaf failing K8, a subjectAltName holding only a URI, under [h]'s intermediate. */
    private fun uriOnly(): Honest =
        Honest(leafExtensions = listOf(WalkerRowsAs.san(TestDer.tlv(0x86, TestDer.ascii("https://leaf.example/")))))

    @Test
    fun `walker (pu1) an unkeyable leaf under a denylisted issuer rejects with DENYLIST, never queried`() {
        val h = uriOnly()
        assertEquals(KeyabilityClause.EXTENSION, WalkerCerts.cert(h.leaf.der).keyabilityClause)
        val f = h.fixture("pu1", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
        val snapshot = layers(Dataset.DENYLIST to listing(h.intermediate))
        for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
            val evaluated = Run.of(f, policy, snapshot, engine).evaluate()
            val v = evaluated.verdict
            assertEquals(Rule.DENYLIST, assertIs<Verdict.Rejected>(v).rule)
            assertEquals(setOf(Rule.DENYLIST, Rule.PARSE_FAILED), v.rules)
            assertEquals(PathStatus.PARSE_FAILED, v.path.status)
            assertEquals(PathReason.PRODUCER_UNKEYABLE, v.path.reason)
            assertEquals(KeyabilityClause.EXTENSION, evaluated.detail().keyabilityClause)
            assertEquals(h.root.bytesHash, ByteString.of(*v.path.anchorSha256!!))
            assertEquals(emptyList(), keys(v))
            assertEquals(emptyList(), v.findings.filterIsInstance<Finding.Crlite>())
            assertEquals(emptyList(), engine.queries, "no engine query")
        }
        // I OneCRL-listed and exempt(ONECRL, anchorIn(A)): the exemption holds, PARSE_FAILED stays.
        val listed = onecrl(h.intermediate)
        val exempt = { base: RevoktPolicy ->
            base
                .newBuilder()
                .exempt(Rule.ONECRL, Exemption.anchorIn(listOf(h.root.bytesHash.toByteArray())))
                .build()
        }
        val allowed = Run.of(f, exempt(RevoktPolicy.DEFAULT), listed).evaluate().verdict
        assertIs<Verdict.Accepted>(allowed)
        assertEquals(listOf(Rule.ONECRL), allowed.findings.filterIsInstance<Finding.Exempted>().map { it.rule })
        val strict = Run.of(f, exempt(RevoktPolicy.STRICT), listed).evaluate().verdict
        assertEquals(Rule.PARSE_FAILED, assertIs<Verdict.Rejected>(strict).rule)
    }

    @Test
    fun `walker (pu1) the re-walk tests an unkeyable leaf's other paths and adds no key for it`() {
        val h = uriOnly()
        val b = h.w.root("B", "Root B")
        val iB = h.w.cert("I_B", h.intermediate.subject, b.subject, signer = b.key)
        h.w.verifies(h.leaf, iB.key)
        val f =
            h.fixture(
                "pu1",
                "re-walk",
                listOf(h.leaf, h.intermediate, iB),
                ExpectedWalk.found(h.path),
                listOf(h.root, b),
            )
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val evaluated =
            Run
                .of(
                    f,
                    snapshot = layers(Dataset.DENYLIST to listing(h.intermediate)),
                    engine = engine,
                ).evaluate()
        val v = evaluated.verdict
        assertIs<Verdict.Accepted>(v, "DEFAULT allows PARSE_FAILED on the clean path")
        assertEquals(setOf(Rule.PARSE_FAILED), v.rules)
        assertEquals(b.bytesHash, ByteString.of(*assertNotNull(v.path.anchorSha256)))
        assertEquals(2, evaluated.detail().pathsFound)
        assertEquals(emptyList(), keys(v), "never queried")
        assertEquals(emptyList(), engine.queries)
    }

    @Test
    fun `an unkeyable leaf's verifiedPath is tested by L1 and L2, never queried and never re-walked`() {
        // B170: as step 4's platform path, the caller's path stays the reported path for the layer.
        val h = uriOnly()
        val f = h.fixture("pu1", "verified", listOf(h.leaf, h.intermediate), ExpectedWalk.found(h.path))
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val rig = EvaluatorRig(f, generation = layers(Dataset.DENYLIST to listing(h.intermediate)), engine = engine)
        val v = rig.evaluate(EvaluationRequest.Builder().verifiedPath(h.path.map { it.der }).build())
        assertEquals(Rule.DENYLIST, assertIs<Verdict.Rejected>(v).rule)
        assertEquals(setOf(Rule.DENYLIST, Rule.PARSE_FAILED), v.rules)
        assertEquals(PathReason.PRODUCER_UNKEYABLE, v.path.reason)
        assertEquals(ChainSource.PLATFORM, v.path.source)
        assertEquals(h.root.bytesHash, ByteString.of(*assertNotNull(v.path.anchorSha256)))
        assertEquals(emptyList(), keys(v))
        assertEquals(emptyList(), engine.queries)
        assertNull(rig.detail(v).rewalkEnd)
        assertEquals(KeyabilityClause.EXTENSION, rig.detail(v).keyabilityClause)
    }

    @Test
    fun `walker (pu2) an unkeyable leaf on a clean path, and with no candidate, is PARSE_FAILED`() {
        val h = uriOnly()
        val f = h.fixture("pu2", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
        val snapshot = layers(Dataset.DENYLIST to listing())
        val evaluated = Run.of(f, snapshot = snapshot).evaluate()
        assertIs<Verdict.Accepted>(evaluated.verdict)
        assertEquals(setOf(Rule.PARSE_FAILED), evaluated.verdict.rules)
        assertEquals(1, evaluated.detail().pathsFound)
        val strict = Run.of(f, RevoktPolicy.STRICT, snapshot).evaluate().verdict
        assertEquals(Rule.PARSE_FAILED, assertIs<Verdict.Rejected>(strict).rule)
        // No candidate for its issuer: PARSE_FAILED, never NO_ISSUER, the walker's reason kept.
        val alone = h.fixture("pu2", "alone", listOf(h.leaf), ExpectedWalk.notFound(NoIssuerReason.NO_CANDIDATE))
        val lone = Run.of(alone, snapshot = snapshot).evaluate()
        assertEquals(PathStatus.PARSE_FAILED, lone.verdict.path.status)
        assertEquals(PathReason.PRODUCER_UNKEYABLE, lone.verdict.path.reason)
        assertEquals(NoIssuerReason.NO_CANDIDATE, lone.detail().walkerReason)
        assertEquals(
            1,
            lone.verdict.findings
                .filterIsInstance<Finding.FallbackNotUsed>()
                .size,
        )
        assertTrue(Rule.NO_ISSUER !in lone.verdict.rules)
    }

    @Test
    fun `walker (pu3) an unkeyable leaf meets the walk's budget and the presented cut, and NOT_DER, as any leaf`() {
        // (y)'s 254 decoys under I1, named like I2 and placed before it: the walk spends its budget.
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val i2 = w.cert("I2", w.name("I2"), root.subject, signer = root.key)
        val i1 = w.cert("I1", w.name("I1"), i2.subject, signer = i2.key)
        val uri = WalkerRowsAs.san(TestDer.tlv(0x86, TestDer.ascii("https://leaf.example/")))
        val leaf = w.cert("L", w.name("leaf.example"), i1.subject, w.leafKey(), i1.key, extensions = listOf(uri))
        val decoys = List(254) { w.cert("J$it", i2.subject, w.name("Junk $it")) }
        val f = w.fixture("pu3", "", listOf(leaf, i1) + decoys + i2, listOf(root), ExpectedWalk.budget())
        val budget = harness(f, snapshot = layers(Dataset.DENYLIST to listing(i1))).evaluate()
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, budget.verdict.path.status)
        assertEquals(PathReason.EXPLORATION_BUDGET, budget.verdict.path.reason)
        assertEquals(KeyabilityClause.EXTENSION, budget.detail().keyabilityClause)
        assertEquals(emptyList(), hits(budget.verdict), "L1/L2 test only found paths")
        // Over MAX_PRESENTED on a trust-manager path: cut at step 3 without a walk, the clause kept.
        val cut = Run.of(f, snapshot = layers(Dataset.DENYLIST to listing(i1))).evaluate()
        assertEquals(PathReason.EXPLORATION_BUDGET, cut.verdict.path.reason)
        assertEquals(KeyabilityClause.EXTENSION, cut.detail().keyabilityClause)
        assertEquals(0, cut.detail().walkStats.candidatesExplored, "no walk")
        // A leaf that is not strict DER under the denylisted issuer: NOT_DER, no walk, no PathHit.
        val h = Honest()
        val notDer =
            h.w.withValidity(K6_VALIDITY) {
                h.w.cert("L6", h.w.name("leaf.example"), h.intermediate.subject, h.w.leafKey(), h.intermediate.key)
            }
        val g = h.fixture("pu3", "not DER", listOf(notDer, h.intermediate), ExpectedWalk.found(h.path))
        val v = Run.of(g, snapshot = layers(Dataset.DENYLIST to listing(h.intermediate))).evaluate()
        assertEquals(Rule.NOT_DER, assertIs<Verdict.Rejected>(v.verdict).rule)
        assertEquals(emptyList(), hits(v.verdict))
        assertEquals(0, v.detail().walkStats.candidatesExplored)
    }
}
