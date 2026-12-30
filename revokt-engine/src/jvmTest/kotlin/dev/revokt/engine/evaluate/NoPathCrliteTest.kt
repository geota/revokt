// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.crlset.TestCrlSet
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureOids
import dev.revokt.testing.WalkerRowsAs
import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §5.1 step 7 "With no path": on `NO_ISSUER`, CRLite is asked about the leaf under each other presented key, and
 * only `REVOKED` under a key that signed the leaf counts. Walker fixture (np8); the same chain over the JDK's own trust
 * manager is revokt-jsse's `NoPathEvidenceTest`.
 */
class NoPathCrliteTest : NoPathFixtures() {
    /** Everything but a revocation, `REVOKED` for [revoked]. */
    private fun engine(
        vararg revoked: FixtureCert,
        otherwise: CrliteQueryResult = CrliteQueryResult.NOT_REVOKED,
    ): StubEngine {
        val keys = revoked.map { it.keyHash }
        return StubEngine { if (it in keys) CrliteQueryResult.REVOKED else otherwise }
    }

    private fun run(
        engine: StubEngine,
        presented: List<ByteArray>,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        verifier: Undecided = counting(),
        snapshot: GenerationSnapshot = snapshot(),
        anchors: List<FixtureCert> = listOf(h.root),
    ): Run {
        val f: WalkerFixture = fixture(presented, anchors)
        return Run(presented, policy, snapshot, engine, decide = decideOver(f, verifier = verifier))
    }

    private fun counting() = Undecided(emptySet()) { error("none") }

    private fun keysAsked(engine: StubEngine): List<ByteString> =
        engine.queries.map { it.issuerSpkiHash.toByteString() }

    private fun answers(v: Verdict): List<Finding.Crlite> = v.findings.filterIsInstance<Finding.Crlite>()

    @Test
    fun `walker (np8) a revoked leaf whose presented issuer is refused is REVOKED in both presets`() {
        for (policy in presets) {
            for (presented in listOf(
                ders(leaf, refused),
                ders(leaf, refused, h.intermediate),
                ders(leaf, stray, h.intermediate, refused),
            )) {
                val engine = engine(refused)
                val v = assertIs<Verdict.Rejected>(run(engine, presented, policy).evaluate().verdict)
                assertEquals(Rule.REVOKED, v.rejectingRule)
                assertEquals(setOf(Rule.REVOKED, Rule.NO_ISSUER), v.firedRules)
                assertEquals(PathStatus.NO_ISSUER, v.path.status)
                assertEquals(emptyList(), v.path.issuerSpkiSha256s, "no path has an issuer key")
                val found = assertNotNull(v.crlite)
                assertEquals(listOf(found), answers(v))
                assertEquals(CrliteQueryResult.REVOKED, found.result)
                assertEquals(refused.keyHash, found.issuerSpkiSha256?.toByteString())
                assertEquals(StubEngine.COVERAGE_END, found.coverageEndMillis)
                val query = engine.queries.first()
                assertEquals(serialOf(leaf).toByteString(), query.serial.toByteString())
            }
        }
    }

    @Test
    fun `walker (np8) no other answer is a finding or fires a rule`() {
        val presented = ders(leaf, refused, h.intermediate)
        for (answer in CrliteQueryResult.entries - CrliteQueryResult.REVOKED) {
            for (policy in presets) {
                val v = run(engine(otherwise = answer), presented, policy).evaluate().verdict
                assertEquals(setOf(Rule.NO_ISSUER), v.firedRules, "$answer")
                assertNull(v.crlite, "$answer")
                assertEquals(emptyList(), answers(v), "$answer")
            }
        }
    }

    @Test
    fun `walker (np8) REVOKED under a key that did not sign the leaf, or may not have, does not count`() {
        val presented = ders(leaf, refused, h.intermediate, stray)
        val others = run(engine(h.intermediate, stray), presented).evaluate().verdict
        assertIs<Verdict.Accepted>(others)
        assertEquals(setOf(Rule.NO_ISSUER), others.firedRules)
        assertEquals(emptyList(), answers(others))
        for (answer in listOf({ VerifyResult.INVALID }, { VerifyResult.UNSUPPORTED }, { error("provider") })) {
            val verifier = Undecided(setOf(leaf), answer)
            val v = run(engine(refused), presented, verifier = verifier).evaluate().verdict
            assertEquals(setOf(Rule.NO_ISSUER), v.firedRules)
        }
    }

    @Test
    fun `walker (np8) nothing is verified unless a key answers REVOKED, and then one signature per such key`() {
        fun calls(
            engine: StubEngine,
            presented: List<ByteArray>,
            snapshot: GenerationSnapshot = snapshot(),
        ): Int {
            val verifier = counting()
            run(engine, presented, verifier = verifier, snapshot = snapshot).evaluate()
            return verifier.calls
        }
        // The ordinary path: the walk's two links, one query, whatever the answer.
        val honest = ders(h.leaf, h.intermediate, stray)
        for (engine in listOf(engine(), engine(h.intermediate), engine(stray))) {
            assertEquals(2, calls(engine, honest))
            assertEquals(listOf(h.intermediate.keyHash), keysAsked(engine))
        }
        // With no path: each distinct key asked once, and the leaf's never, though the leaf is presented again.
        val strays =
            List(
                RevoktLimits.FALLBACK_MAX_PRESENTED - 5,
            ) { h.w.cert("S$it", h.w.name("Stray $it"), h.w.name("Nobody")) }
        val presented = ders(leaf, refused, refused, stray, leaf, *strays.toTypedArray())
        val clean = engine()
        val walk = calls(engine(), presented, snapshot(null))
        assertEquals(walk, calls(clean, presented), "no more than with no generation to ask")
        assertEquals((listOf(refused, stray) + strays).map { it.keyHash }, keysAsked(clean))
        assertEquals(walk + 1, calls(engine(stray), presented))
        assertEquals(walk + 2 + strays.size, calls(engine(refused, stray, *strays.toTypedArray()), presented))
    }

    @Test
    fun `walker (np8) the links L1 and L2 verified do not use up the leaf's`() {
        val anchors =
            List(RevoktLimits.MAX_EXPLORED + 1) { h.w.root("U$it", "Unrelated $it") }
        val snapshot =
            GenerationSnapshot(
                EPOCH,
                mapOf(
                    Dataset.CRLITE to generation().served(),
                    Dataset.DENYLIST to generation().copy(pathEvidence = listing(*anchors.toTypedArray())),
                ),
            )
        val verifier = counting()
        val run = run(engine(refused), ders(leaf, refused), verifier = verifier, snapshot = snapshot, anchors = anchors)
        val v = run.evaluate().verdict
        assertTrue(verifier.calls >= RevoktLimits.MAX_EXPLORED, "the bound is spent: ${verifier.calls}")
        assertEquals(setOf(Rule.REVOKED, Rule.NO_ISSUER), v.firedRules)
    }

    @Test
    fun `nothing is asked with no generation, for a leaf no filter holds, or on another status`() {
        val none = engine(refused)
        val v = run(none, ders(leaf, refused), snapshot = snapshot(null)).evaluate().verdict
        assertEquals(emptyList(), answers(v))
        assertEquals(emptyList(), none.queries)

        val uri = WalkerRowsAs.san(TestDer.tlv(0x86, TestDer.ascii("https://a.example/")))
        val unkeyable =
            h.w.cert(
                "L_U",
                h.w.name("a.example"),
                refused.subject,
                h.w.leafKey(),
                refused.key,
                extensions = listOf(uri),
            )
        val long = ders(leaf, refused) + List(RevoktLimits.FALLBACK_MAX_PRESENTED) { stray.der }
        for ((presented, status) in listOf(
            ders(unkeyable, refused) to PathStatus.PARSE_FAILED,
            listOf(unreadable, refused.der) to PathStatus.PARSE_FAILED,
            long to PathStatus.PATH_BUDGET_EXCEEDED,
        )) {
            val engine = engine(refused)
            assertEquals(
                status,
                run(engine, presented)
                    .evaluate()
                    .verdict.path.status,
            )
            assertEquals(emptyList(), engine.queries, "$status")
        }
    }

    @Test
    fun `a shadow policy reads the same answers, with a condition too, and asks nothing again`() {
        val conditioned =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .distrustWhen(Conditions.blocking(stray))
                .build()
        for (revoked in listOf(listOf(refused), emptyList())) {
            for (shadow in listOf(RevoktPolicy.STRICT, conditioned)) {
                val engine = engine(*revoked.toTypedArray())
                val e = run(engine, ders(leaf, refused, stray)).evaluate(keepAnswers = true)
                val asked = engine.queries.size
                val v = assertNotNull(e.shadow(shadow.form))
                assertEquals(revoked.isNotEmpty(), Rule.REVOKED in v.firedRules)
                assertEquals(answers(e.verdict), answers(v))
                assertEquals(asked, engine.queries.size)
            }
        }
    }

    @Test
    fun `walker (np8) a query that throws after a confirmed REVOKED leaves it standing`() {
        for (policy in presets) {
            val engine =
                StubEngine { if (it == refused.keyHash) CrliteQueryResult.REVOKED else error("a later query throws") }
            val run = run(engine, ders(leaf, refused, stray), policy)
            val v = assertIs<Verdict.Rejected>(run.evaluate().verdict)
            assertEquals(listOf(refused, stray).map { it.keyHash }, keysAsked(engine))
            assertEquals(Rule.REVOKED, v.rejectingRule)
            assertEquals(setOf(Rule.REVOKED, Rule.ENGINE_ERROR, Rule.NO_ISSUER), v.firedRules)
            assertEquals(refused.keyHash, assertNotNull(v.crlite).issuerSpkiSha256?.toByteString())
            assertEquals(1, engineErrors(v).size)
        }
    }

    @Test
    fun `walker (np8) what step 7 verifies changes no L1 or L2 answer of a shadow with a condition`() {
        // A listed anchor with the name of the leaf's issuer, past the bound: whether it signed the leaf is undecided.
        val rsa = { h.w.key(FixtureOids.RSA_KEY) }
        val anchor = h.w.root("A", "Refused under R", rsa())
        val issuer = h.w.cert("X", anchor.subject, h.root.subject, rsa(), h.root.key, extensions = listOf(codeSigning))
        val below =
            h.w.cert(
                "L",
                h.w.name("leaf.example"),
                issuer.subject,
                h.w.leafKey(),
                issuer.key,
                sigOid = FixtureOids.SHA256_RSA,
            )
        // The anchor's key in a certificate that is not listed: step 7 asks about it, and verifies the leaf under it.
        val copy = h.w.cert("C", h.w.name("Copy"), h.w.name("Nobody"), anchor.key)
        val unrelated = List(RevoktLimits.MAX_EXPLORED) { h.w.root("U$it", "Unrelated $it", rsa()) }
        val snapshot =
            GenerationSnapshot(
                EPOCH,
                mapOf(
                    Dataset.CRLITE to generation().served(),
                    Dataset.DENYLIST to
                        generation().copy(pathEvidence = listing(*unrelated.toTypedArray(), anchor)),
                ),
            )
        val engine = engine(copy)
        val run =
            run(engine, ders(below, issuer, copy), snapshot = snapshot, anchors = unrelated + anchor)
        val e = run.evaluate(keepAnswers = true)
        assertTrue(copy.keyHash in keysAsked(engine))
        assertEquals(listOf(anchor.bytesHash), hits(e.verdict).map { it.certSha256.toByteString() })
        val conditioned =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .distrustWhen(Conditions.blocking(stray))
                .build()
        val shadow = assertNotNull(e.shadow(conditioned.form))
        assertEquals(hits(e.verdict), hits(shadow))
        assertTrue(Rule.DENYLIST in shadow.firedRules)
    }

    @Test
    fun `a CRLSet or denylist hit stands beside it`() {
        val file = TestCrlSet().record(refused.keyHash.toByteArray(), serialOf(leaf))
        val (dataset, evidence) = crlSet(file)
        val snapshot =
            GenerationSnapshot(
                EPOCH,
                mapOf(
                    Dataset.CRLITE to generation().served(),
                    dataset to generation().copy(pathEvidence = evidence),
                ),
            )
        val (asked, unrevoked) = List(2) { counting() }
        run(engine(), ders(leaf, refused), verifier = unrevoked, snapshot = snapshot).evaluate()
        val v = run(engine(refused), ders(leaf, refused), verifier = asked, snapshot = snapshot).evaluate().verdict
        assertEquals(setOf(Rule.REVOKED, Rule.CRLSET, Rule.NO_ISSUER), v.firedRules)
        assertEquals(unrevoked.calls, asked.calls, "the CRLSet's serial had the link verified already")
    }
}
