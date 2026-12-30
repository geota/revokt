// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class, dev.revokt.RevoktTestingApi::class)

package dev.revokt.engine.walker

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.EPOCH
import dev.revokt.engine.evaluate.Evaluated
import dev.revokt.engine.evaluate.Run
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.generation
import dev.revokt.engine.evaluate.served
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureWorld
import dev.revokt.testing.WalkerRowsAs
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Walker fixture (au)'s hidden hit (onecrl.md §4 "Certificates that are not strict DER", B177): the chain is
 * leaf → X → Y → P, X and P only in the preload, P under a root in neither set, Y presented and OneCRL-listed. No path
 * ends at an anchor, so step 6 (B171) leaves a re-encoded Y's chain with the shorter, clean `PRELOAD` path leaf → X.
 */
class WalkerPreloadHiddenHitTest {
    private val w = FixtureWorld()
    private val root = w.root("R", "Root")
    private val p = w.cert("P", w.name("P"), w.name("Gone"))
    private val y = w.cert("Y", w.name("Y"), p.subject, signer = p.key)
    private val x = w.cert("X", w.name("X"), y.subject, signer = y.key)
    private val leaf = w.cert("L", w.name("leaf.example"), x.subject, w.leafKey(), x.key)

    private val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)

    /** [c] with another outer `signatureAlgorithm`: the same TBS and link, and not strict DER (§9.2). */
    private fun reEncoded(c: FixtureCert): FixtureCert =
        w.withOuterAlgorithm(c, TestDer.seq(TestDer.oid("1.2.840.113549.1.1.11")))

    private fun id(der: ByteArray) =
        WalkerCerts.parse(der).let { it.rawIssuer().toByteString() to it.rawSerial().toByteString() }

    /** A OneCRL generation listing [listed] by issuer and serial, as a record does, so their re-encoded copies too. */
    private fun listing(vararg listed: FixtureCert): PathEvidence {
        val ids = listed.map { id(it.der) }
        return PathEvidence { path, i ->
            val c = checkNotNull(path[i])
            if ((c.issuerRaw.toByteString() to c.serial.toByteString()) in ids) listOf("rec") else emptyList()
        }
    }

    @Suppress("LongParameterList") // The evaluation's inputs, each with a default.
    private fun evaluate(
        presented: List<FixtureCert>,
        evidence: PathEvidence,
        preload: List<FixtureCert> = listOf(x, p),
        denylist: PathEvidence = listing(),
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        engine: StubEngine = this.engine,
        anchors: List<FixtureCert> = listOf(root),
    ): Evaluated {
        val f =
            WalkerFixture(
                "au",
                "hidden hit",
                presented.map { it.der },
                anchors.map { it.der },
                w.ok,
                ExpectedWalk.found(listOf(leaf, x)).copy(terminal = TerminalKind.PRELOAD),
                preload = preload.map { it.der },
            )
        val generations =
            GenerationSnapshot(
                EPOCH,
                mapOf(
                    Dataset.CRLITE to generation().served(),
                    Dataset.ONECRL to generation().copy(pathEvidence = evidence),
                    Dataset.DENYLIST to generation().copy(pathEvidence = denylist),
                ),
            )
        return Run(f.presented, policy, generations, engine) { WalkerHarness.decide(f, null) }.evaluate()
    }

    private fun assertHidden(
        e: Evaluated,
        listed: FixtureCert,
    ) {
        val v = assertIs<Verdict.Rejected>(e.verdict)
        assertEquals(Rule.NOT_DER, v.rejectingRule)
        assertEquals(setOf(Rule.NOT_DER), v.firedRules, "a hit on no reported path fires no rule by itself")
        assertEquals(PathStatus.NOT_DER, v.path.status)
        assertNull(v.path.reason)
        assertNull(v.path.anchorCertSha256)
        assertEquals(listOf(x.keyHash), v.path.issuerSpkiSha256s.map { it.toByteString() })
        assertEquals(1, engine.queries.size, "the leaf issuer's key is still queried")
        val detail = checkNotNull(e.decision).detail
        assertNotNull(detail.derClause)
        assertEquals(emptyList(), detail.reportedPathSha256s)
        assertEquals(0, detail.pathsFound)
        val hit = v.findings.filterIsInstance<Finding.PathHit>().last()
        assertEquals(listed.bytesHash, hit.certSha256.toByteString())
        assertEquals(false, hit.onReportedPath)
    }

    @Test
    fun `walker (au) a listed Y re-encoded on a PRELOAD-only chain is NOT_DER, as the honest chain is rejected`() {
        assertEquals(
            Rule.ONECRL,
            assertIs<Verdict.Rejected>(evaluate(listOf(leaf, y), listing(y)).verdict).rejectingRule,
        )
        engine.queries.clear()
        val copy = reEncoded(y)
        assertHidden(evaluate(listOf(leaf, copy), listing(y)), copy)
    }

    @Test
    fun `walker (au) a listed certificate above a re-encoded one is not hidden either`() {
        val copy = reEncoded(y)
        assertHidden(evaluate(listOf(leaf, copy), listing(p)), p)
    }

    @Test
    fun `walker (au) a re-encoded Y with nothing listed on its path leaves the PRELOAD path standing`() {
        val e = evaluate(listOf(leaf, reEncoded(y)), listing(root))
        val v = assertIs<Verdict.Accepted>(e.verdict)
        assertEquals(PathStatus.FOUND, v.path.status)
        assertEquals(listOf(leaf, x).map { it.bytesHash }, checkNotNull(e.decision).detail.reportedPathSha256s)
        assertEquals(1, engine.queries.size)
    }

    @Test
    fun `walker (au) a re-encoded anchor the chain does not reach changes nothing`() {
        // Every presented certificate is strict DER, so the anchor alone makes step 8 look again.
        val anchors = listOf(reEncoded(root))
        val clean = evaluate(listOf(leaf, y), listing(), anchors = anchors).verdict
        assertEquals(PathStatus.FOUND, assertIs<Verdict.Accepted>(clean).path.status)
        val listed = assertIs<Verdict.Rejected>(evaluate(listOf(leaf, y), listing(y), anchors = anchors).verdict)
        assertEquals(setOf(Rule.ONECRL), listed.firedRules)
        assertEquals(PathStatus.FOUND, listed.path.status)
    }

    @Test
    fun `walker (au) a re-encoded listed certificate beside a clean way to P leaves the accept standing`() {
        // Y2, Y's name and key under P with its own serial, is clean: the honest chain is accepted through it, and so is
        // the chain with Y re-encoded, before it or after it, which an attacker can do to any chain.
        val y2 = w.cert("Y2", y.subject, p.subject, key = y.key, signer = p.key)
        for (presented in listOf(listOf(leaf, y, y2), listOf(leaf, reEncoded(y), y2), listOf(leaf, y2, reEncoded(y)))) {
            val at = presented.map { it.label }.toString()
            assertIs<Verdict.Accepted>(evaluate(presented, listing(y)).verdict, at)
        }
        // Y2 re-encoded too: the chain is still the honest one, whose way through Y2 is clean.
        assertIs<Verdict.Accepted>(evaluate(listOf(leaf, reEncoded(y), reEncoded(y2)), listing(y)).verdict)
    }

    @Test
    fun `walker (au) a clean PRELOAD path the re-walk stopped at is held to the same rule`() {
        // X's second certificate X2 under Q, listed: the first path hits, and the re-walk stops at the clean leaf → X,
        // which only a re-encoded, listed Y leaves clean.
        val q = w.cert("Q", w.name("Q"), w.name("Gone too"))
        val x2 = w.cert("X2", x.subject, q.subject, key = x.key, signer = q.key)
        val copy = reEncoded(y)
        val e = evaluate(listOf(leaf, x2, copy), listing(x2, y), listOf(q, x, p))
        assertHidden(e, copy)
        assertEquals(RewalkEnd.COMPLETE, checkNotNull(e.decision).detail.rewalkEnd)
        engine.queries.clear()
        assertIs<Verdict.Accepted>(evaluate(listOf(leaf, x2, copy), listing(x2), listOf(q, x, p)).verdict)
    }

    @Test
    fun `walker (au) a matcher that throws on the re-encoded certificate is an incomplete check, never clean`() {
        val copy = reEncoded(y)
        val evidence =
            PathEvidence { path, i ->
                check(checkNotNull(path[i]).bytesHash != copy.bytesHash) { "matcher" }
                emptyList()
            }
        val v = evaluate(listOf(leaf, copy), evidence).verdict
        assertTrue(Rule.ENGINE_ERROR in v.firedRules, "$v")
    }

    @Test
    fun `walker (au) a matcher failure on the reported path does not hide the hit`() {
        val copy = reEncoded(y)
        val hit = listing(y)
        val evidence =
            PathEvidence { path, i ->
                check(checkNotNull(path[i]).bytesHash != x.bytesHash) { "matcher" }
                hit.hits(path, i)
            }
        for ((presented, rule) in listOf(y to Rule.ONECRL, copy to Rule.NOT_DER)) {
            val v = assertIs<Verdict.Rejected>(evaluate(listOf(leaf, presented), evidence).verdict)
            assertTrue(rule in v.firedRules && Rule.ENGINE_ERROR in v.firedRules, "$v")
        }
    }

    @Test
    fun `walker (au) under a policy that allows NOT_DER the hidden hit's exit still queries the leaf`() {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NOT_DER, Outcome.ALLOW)
                .build()
        val revoked = StubEngine.always(CrliteQueryResult.REVOKED)
        val v = evaluate(listOf(leaf, reEncoded(y)), listing(y), policy = policy, engine = revoked).verdict
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.REVOKED, Rule.NOT_DER), v.firedRules)
    }

    @Test
    fun `walker (au) the hidden hit's exit keeps an unkeyable leaf's PARSE_FAILED`() {
        val san = TestDer.tlv(0x86, TestDer.ascii("https://leaf.example/"))
        val unkeyable =
            w.cert(
                "U",
                w.name("leaf.example"),
                x.subject,
                w.leafKey(),
                x.key,
                extensions = listOf(WalkerRowsAs.san(san)),
            )
        assertNotNull(WalkerCerts.cert(unkeyable.der).keyabilityClause)
        val policy =
            RevoktPolicy.STRICT
                .newBuilder()
                .rule(Rule.NOT_DER, Outcome.ALLOW)
                .build()

        fun decide(
            presented: FixtureCert,
            onecrl: PathEvidence,
        ) = assertIs<Verdict.Rejected>(evaluate(listOf(unkeyable, presented), onecrl, policy = policy).verdict)
        assertEquals(setOf(Rule.ONECRL, Rule.PARSE_FAILED), decide(y, listing(y)).firedRules)
        assertEquals(setOf(Rule.PARSE_FAILED), decide(reEncoded(y), listing()).firedRules)
        val v = decide(reEncoded(y), listing(y))
        assertEquals(Rule.PARSE_FAILED, v.rejectingRule)
        assertEquals(setOf(Rule.PARSE_FAILED, Rule.NOT_DER), v.firedRules)
        assertEquals(PathStatus.NOT_DER, v.path.status)
        assertEquals(0, engine.queries.size, "such a leaf has no key")
    }

    @Test
    fun `walker (au) an allowed hit on the reported path does not hide another rule's`() {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.ONECRL, Outcome.ALLOW)
                .build()

        fun decide(
            presented: List<FixtureCert>,
            denylist: PathEvidence,
            onecrl: PathEvidence = listing(x),
        ) = evaluate(presented, onecrl, denylist = denylist, policy = policy).verdict
        assertEquals(Rule.DENYLIST, assertIs<Verdict.Rejected>(decide(listOf(leaf, y), listing(y))).rejectingRule)
        val v = assertIs<Verdict.Rejected>(decide(listOf(leaf, reEncoded(y)), listing(y)))
        assertEquals(setOf(Rule.ONECRL, Rule.NOT_DER), v.firedRules, "the fired rule stays beside it")
        // With only the allowed rule on every path, a copy beside Y, or Y re-encoded, changes nothing.
        assertIs<Verdict.Accepted>(decide(listOf(leaf, reEncoded(y), y), listing(), listing(x, y)))
        assertIs<Verdict.Accepted>(decide(listOf(leaf, reEncoded(y)), listing(), listing(x, y)))
    }
}
