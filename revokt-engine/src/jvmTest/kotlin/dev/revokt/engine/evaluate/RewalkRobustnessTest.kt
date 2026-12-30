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
import dev.revokt.SignatureVerifier
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.Cert
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.K6_VALIDITY
import dev.revokt.engine.walker.LruMap
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.PresentedReads
import dev.revokt.engine.walker.Rewalk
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
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The re-walk at its edges (onecrl.md §4 "The re-walk"; PR #561 review): step 7 over the keys the re-walk adds, a
 * platform re-walk's presented reads, a re-walk that throws, the trigger's limits (B170), the memo across an eviction,
 * the comparison budget, and the first clean `ANCHOR` stop.
 */
@OptIn(RevoktTestingApi::class)
class RewalkRobustnessTest {
    /** A certificate the parser rejects as `OVERSIZE`, with no strict-DER clause, so a platform path keeps a gap. */
    private val oversized = ByteArray(RevoktLimits.MAX_CERT_BYTES + 1)

    /** Decision steps 1 to 6 for [f]'s anchors over [presented], step 4 returning [platform]. */
    private fun stepFour(
        f: WalkerFixture,
        presented: List<ByteArray>,
        platform: List<ByteArray>,
    ): (Long) -> PathDecision =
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
                    stepFour = StepFour("h.test", PlatformPaths { _, _ -> platform }),
                ),
            )
        }

    @Test
    fun `a key the re-walk recovers is queried, beside the ENGINE_ERROR of the keyless platform path`() {
        // The platform path's second certificate does not parse, so it has no key; R's hit runs the re-walk, which
        // completes leaf → I_B → B, clean, with I's key.
        val c = CrossSigned()
        val f = c.fixture()
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val platform = listOf(c.h.leaf.der, oversized, c.h.root.der)
        val evaluated =
            Run(
                f.presented,
                snapshot = onecrl(c.h.root),
                engine = engine,
                decide = stepFour(f, f.presented, platform),
            ).evaluate()
        val v = evaluated.verdict
        assertEquals(listOf(c.h.intermediate.keyHash), keys(v))
        assertEquals(keys(v), engine.queries.map { ByteString.of(*it.issuerSpkiHash) }, "step 7 queries the final keys")
        assertEquals(1, v.findings.filterIsInstance<Finding.Crlite>().size)
        assertTrue(Rule.ENGINE_ERROR in v.firedRules, "the keyless first path's error stands")
        assertEquals(c.b.bytesHash, ByteString.of(*assertNotNull(v.path.anchorCertSha256)))
    }

    @Test
    fun `a platform re-walk's presented parses reach the exemption, its mismatch finding once`() {
        val c = CrossSigned()
        val other = TestDer.seq(TestDer.oid("1.2.840.113549.1.1.11"))
        val mismatched =
            c.h.w.withOuterAlgorithm(
                c.h.w.cert("M", c.h.w.name("Other"), c.h.w.name("Other issuer")),
                other,
            )
        val presented = listOf(c.h.leaf.der, c.h.intermediate.der, mismatched.der)
        val f = c.fixture()
        val seen = ArrayList<Boolean>()
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exempt(
                    Rule.ONECRL,
                    Exemption { context ->
                        val chain = assertNotNull(context.chain)
                        seen += chain.parsed(1)
                        seen += chain.parsed(2)
                        false
                    },
                ).build()
        val v =
            Run(presented, policy, onecrl(c.h.intermediate), decide = stepFour(f, presented, c.h.path.map { it.der }))
                .evaluate()
                .verdict
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(listOf(true, true), seen, "the issuers the re-walk read are parsed for the exemption")
        assertEquals(listOf(2), v.findings.filterIsInstance<Finding.AlgorithmIdMismatch>().map { it.certIndex })
    }

    @Test
    fun `a re-walk run again on a PLATFORM chain reads, drops and reports each presented certificate once`() {
        val c = CrossSigned()
        val mismatched =
            c.h.w.withOuterAlgorithm(
                c.h.w.cert("M", c.h.w.name("Other"), c.h.w.name("Other issuer")),
                TestDer.seq(TestDer.oid("1.2.840.113549.1.1.11")),
            )
        val presented = listOf(c.h.leaf.der, c.h.intermediate.der, mismatched.der, oversized)
        val f = c.fixture()
        val rewalk = assertNotNull(stepFour(f, presented, c.h.path.map { it.der })(NOW).rewalk)
        val paths =
            List(2) {
                ArrayList<List<ByteString>>().also { found ->
                    rewalk.run {
                        found +=
                            it.certs.map { c -> c.bytesHash }
                        ; false
                    }
                }
            }
        assertEquals(paths[0], paths[1])
        assertEquals(1, rewalk.reads().dropped)
        assertEquals(1, rewalk.reads().findings.size)
    }

    @Test
    fun `a re-walk that throws keeps the first path's hit, fires ENGINE_ERROR, and step 7 still runs`() {
        val c = CrossSigned()
        val f = c.fixture()
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val snapshot = layers(Dataset.DENYLIST to listing(c.h.intermediate))

        fun throwing(t: Throwable): (Long) -> PathDecision =
            { now ->
                val d = Run.decideFixture(f, null, now)
                val sym = SymVerifier(f.ok, f.unsupported)
                val context = DecideContext(sym, emptySet(), lruMap(1), null, now, platformOnly = false)
                val rewalk =
                    Rewalk(
                        { throw t },
                        { PresentedReads(0, d.parses, d.findings) },
                        f.index(),
                        context,
                        HashMap(),
                        null,
                        false,
                    )
                PathDecision(
                    d.path,
                    d.detail,
                    d.issuerKeys,
                    d.serial,
                    d.scts,
                    d.findings,
                    d.parses,
                    d.reportedPath,
                    rewalk,
                )
            }
        val evaluated =
            Run(
                f.presented,
                snapshot = snapshot,
                engine = engine,
                decide = throwing(IllegalStateException("boom")),
            ).evaluate()
        val v = evaluated.verdict
        assertIs<Verdict.Rejected>(v)
        assertTrue(Rule.DENYLIST in v.firedRules, "the confirmed hit still fires")
        assertTrue(Rule.ENGINE_ERROR in v.firedRules)
        assertEquals(
            listOf(Rule.DENYLIST to c.h.intermediate.bytesHash),
            hits(v).map { it.rule to ByteString.of(*it.certSha256) },
        )
        assertEquals(listOf(c.h.intermediate.keyHash), engine.queries.map { ByteString.of(*it.issuerSpkiHash) })
        assertNull(evaluated.detail().rewalkEnd, "a re-walk that threw neither completed nor spent its budget")
        // A fatal error is never caught.
        assertFailsWith<OutOfMemoryError> {
            Run(f.presented, snapshot = snapshot, decide = throwing(OutOfMemoryError("fatal"))).evaluate()
        }
    }

    @Test
    fun `a re-walk that throws after completing a path keeps that path's evidence and key`() {
        // leaf → I → R and leaf → I_B → B both hit, I_B under its own key; the presented list throws on the second
        // read of its last entry, which comes after the re-walk completed leaf → I_B → B.
        val h = Honest()
        val b = h.w.root("B", "Root B")
        val iB = h.w.cert("I_B", h.intermediate.subject, b.subject, signer = b.key)
        h.w.verifies(h.leaf, iB.key)
        val x = h.w.cert("X", h.w.name("Unrelated"), h.w.name("Unrelated issuer"))
        val f =
            h.w.fixture(
                "throw",
                "",
                listOf(h.leaf, h.intermediate, iB, x),
                listOf(h.root, b),
                ExpectedWalk.found(h.path),
            )
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val decideThrowing: (Long) -> PathDecision = { now ->
            val d = Run.decideFixture(f, null, now)
            val index = f.index()
            val certs = f.presented.map { index.cert(WalkerCerts.parse(it)) }
            var lastReads = 0
            val presented =
                object : AbstractList<Cert>() {
                    override val size: Int get() = certs.size

                    override fun get(index: Int): Cert {
                        if (index == certs.lastIndex) check(++lastReads < 2) { "the presented chain went away" }
                        return certs[index]
                    }
                }
            val sym = SymVerifier(f.ok, f.unsupported)
            val context = DecideContext(sym, emptySet(), lruMap(1), null, now, platformOnly = false)
            val rewalk =
                Rewalk(
                    { presented },
                    { PresentedReads(0, d.parses, d.findings) },
                    index,
                    context,
                    HashMap(),
                    null,
                    false,
                )
            PathDecision(d.path, d.detail, d.issuerKeys, d.serial, d.scts, d.findings, d.parses, d.reportedPath, rewalk)
        }
        val evaluated =
            Run(f.presented, snapshot = onecrl(h.root, b), engine = engine, decide = decideThrowing).evaluate()
        val v = evaluated.verdict
        assertEquals(setOf(Rule.ONECRL, Rule.ENGINE_ERROR), v.firedRules)
        assertEquals(2, evaluated.detail().pathsFound, "the completed second path is kept")
        assertEquals(listOf(h.intermediate.keyHash, iB.keyHash), keys(v))
        assertEquals(keys(v), engine.queries.map { ByteString.of(*it.issuerSpkiHash) })
        assertEquals(listOf(hit(Rule.ONECRL, h.root, true), hit(Rule.ONECRL, b, false)), hits(v))
    }

    @Test
    fun `a CRLSet hit on the leaf runs no re-walk, though it depends on the path's parent`() {
        // B170 (b): a hit of the leaf's serial under the first path's parent key; I_B, under its own key and anchor B,
        // would un-block the serial, but its path is never sought, since that could only weaken the rejection.
        val h = Honest()
        val b = h.w.root("B", "Root B")
        val iB = h.w.cert("I_B", h.intermediate.subject, b.subject, signer = b.key)
        h.w.verifies(h.leaf, iB.key)
        val f =
            h.w.fixture(
                "crlset",
                "",
                listOf(h.leaf, h.intermediate, iB),
                listOf(h.root, b),
                ExpectedWalk.found(h.path),
            )
        val tested = HashSet<ByteString>()
        val parentKeyed =
            PathEvidence { path, i ->
                tested += requireNotNull(path[i]).bytesHash
                if (i == 0 && path[1]?.spkiHash == h.intermediate.keyHash) listOf("serial") else emptyList()
            }
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val evaluated = Run.of(f, snapshot = layers(Dataset.CRLSET to parentKeyed), engine = engine).evaluate()
        assertEquals(Rule.CRLSET, assertIs<Verdict.Rejected>(evaluated.verdict).rejectingRule)
        assertNull(evaluated.detail().rewalkEnd)
        assertEquals(1, evaluated.detail().pathsFound)
        assertEquals(hashes(h.leaf, h.intermediate, h.root).toSet(), tested, "only the first path is tested")
        assertEquals(listOf(h.intermediate.keyHash), engine.queries.map { ByteString.of(*it.issuerSpkiHash) })
    }

    @Test
    fun `an incomplete first path with no hit runs no re-walk, and its ENGINE_ERROR stands`() {
        // B170 (a): the trigger is a hit; I's check throws, so the first path is unevaluable, not clean, and not hit.
        val c = CrossSigned()
        val throwsOnI =
            PathEvidence { path, i ->
                check(requireNotNull(path[i]).bytesHash != c.h.intermediate.bytesHash) { "unreadable" }
                emptyList()
            }
        val evaluated = Run.of(c.fixture(), snapshot = layers(Dataset.ONECRL to throwsOnI)).evaluate()
        assertTrue(Rule.ENGINE_ERROR in evaluated.verdict.firedRules)
        assertNull(evaluated.detail().rewalkEnd)
        assertEquals(1, evaluated.detail().pathsFound)
        assertEquals(c.h.root.bytesHash, ByteString.of(*assertNotNull(evaluated.verdict.path.anchorCertSha256)))
    }

    /** A cross-call memo that forgets everything once [evicted], as another evaluation's puts would make it. */
    private class Evicting : LruMap<Pair<ByteString, ByteString>, VerifyResult> {
        private val map = HashMap<Pair<ByteString, ByteString>, VerifyResult>()
        var evicted = false

        override fun get(key: Pair<ByteString, ByteString>): VerifyResult? = if (evicted) null else map[key]

        override fun put(
            key: Pair<ByteString, ByteString>,
            value: VerifyResult,
        ) {
            if (!evicted) map[key] = value
        }

        override val size: Int get() = if (evicted) 0 else map.size
    }

    @Test
    fun `a cross-call memo hit of the first walk survives its eviction before the re-walk`() {
        val c = CrossSigned()
        val f = c.fixture()
        val shared = Evicting()
        var calls = 0
        val sym = SymVerifier(f.ok, f.unsupported)
        val counting =
            object : SignatureVerifier by sym {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ) = sym.verify(sigAlg, spki, message, signature).also { calls++ }
            }

        fun decideNow(now: Long): PathDecision =
            decide(
                f.presented,
                f.index(),
                WalkerHarness.snapshot(f.snapshot),
                DecideContext(counting, sym.unsupportedOids(), shared, null, now, platformOnly = false),
            )
        decideNow(NOW) // warms the shared memo with leaf/I and I/R
        calls = 0
        Run(f.presented, snapshot = onecrl(c.h.intermediate)) { now -> decideNow(now).also { shared.evicted = true } }
            .evaluate()
        // The first walk answered from the shared memo; the re-walk answers leaf/I, I/R and leaf/I_B (I's key) from the
        // evaluation's memo and verifies only I_B/B.
        assertEquals(1, calls)
    }

    @Test
    fun `the re-walk's spent comparison budget leaves the hit path, never PATH_BUDGET_EXCEEDED`() {
        // 300 leaf names; after the hit path, two candidates named like I with 501 permitted subtrees each cost 150,300
        // comparisons apiece, so the second passes NameConstraints.MAX_COMPARISONS before the clean I_B.
        val names = List(300) { WalkerRowsAs.dns("n$it.leaf.example") }
        val subtrees =
            WalkerRowsAs.nameConstraints(
                permitted = List(500) { WalkerRowsAs.dns("s$it.leaf.example") } + WalkerRowsAs.dns("leaf.example"),
            )
        val c = CrossSigned(Honest(leafExtensions = listOf(WalkerRowsAs.san(names))))
        val j =
            List(
                2,
            ) { c.h.w.cert("J$it", c.h.intermediate.subject, c.h.w.name("Junk $it"), extensions = listOf(subtrees)) }
        val evaluated = Run.of(c.fixture(*j.toTypedArray()), snapshot = onecrl(c.h.intermediate)).evaluate()
        val v = evaluated.verdict
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(PathStatus.FOUND, v.path.status)
        assertTrue(Rule.PATH_BUDGET_EXCEEDED !in v.firedRules)
        assertEquals(RewalkEnd.BUDGET, evaluated.detail().rewalkEnd)
        assertEquals(1, evaluated.detail().pathsFound)
        assertEquals(2, evaluated.detail().walkStats.candidatesExplored, "the first walk's counters")
    }

    @Test
    fun `the re-walk stops at the first clean ANCHOR path, never testing, counting or keying a third`() {
        val c = CrossSigned()
        val anchorC = c.h.w.root("C", "Root C")
        val iC = c.h.w.cert("I_C", c.h.intermediate.subject, anchorC.subject, signer = anchorC.key)
        c.h.w.verifies(c.h.leaf, iC.key)
        val f =
            c.h.w.fixture(
                "pl2",
                "three",
                listOf(c.h.leaf, c.h.intermediate, c.iB, iC),
                listOf(c.h.root, c.b, anchorC),
                ExpectedWalk.found(c.h.path),
            )
        val tested = HashSet<ByteString>()
        val evidence =
            PathEvidence { path, i ->
                val hash = requireNotNull(path[i]).bytesHash
                tested += hash
                if (hash == c.h.intermediate.bytesHash) listOf("rec") else emptyList()
            }
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val evaluated = Run.of(f, snapshot = layers(Dataset.ONECRL to evidence), engine = engine).evaluate()
        assertIs<Verdict.Accepted>(evaluated.verdict)
        assertEquals(hashes(c.h.leaf, c.iB, c.b), evaluated.detail().reportedPathSha256s)
        assertEquals(2, evaluated.detail().pathsFound)
        assertTrue(iC.bytesHash !in tested && anchorC.bytesHash !in tested, "the third path is never tested")
        assertEquals(listOf(c.h.intermediate.keyHash), engine.queries.map { ByteString.of(*it.issuerSpkiHash) })
    }
}
