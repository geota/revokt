// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.EngineErrorProducer
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.crlset.TestCrlSet
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.ByteChain
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.WalkerRowsAs
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * onecrl.md §4 "With no path": a decision that ends `NO_ISSUER` or `PARSE_FAILED` with no path to test has every
 * presented certificate the parser reads tested by L1 and L2, so a listed intermediate's key holder cannot hide it
 * behind a certificate revokt refuses and the platform accepts. Walker fixtures (np1) to (np6), and (np7) in [NoPathAnchorTest]; the same chains over
 * the JDK's own trust manager and TLS are revokt-jsse's `NoPathEvidenceTest`.
 */
class NoPathLayerTest : NoPathFixtures() {
    @Test
    fun `walker (np1) a listed intermediate behind a refused sub-CA rejects by each dataset in both presets`() {
        for (policy in presets) {
            for ((dataset, rule) in listOf(
                Dataset.DENYLIST to Rule.DENYLIST,
                Dataset.ONECRL to Rule.ONECRL,
                Dataset.CRLSET to Rule.CRLSET,
            )) {
                val e =
                    evaluated(ders(leaf, refused, h.intermediate), dataset to listing(h.intermediate), policy = policy)
                assertEvidence(e, rule, PathStatus.NO_ISSUER, PathReason.ALL_CANDIDATES_INVALID, h.intermediate)
            }
        }
    }

    @Test
    fun `walker (np1) with nothing listed, or no L1 or L2 generation, the verdict is NO_ISSUER's alone`() {
        val presented = ders(leaf, refused, h.intermediate)
        for (e in listOf(evaluated(presented, Dataset.ONECRL to listing(stray)), evaluated(presented))) {
            assertIs<Verdict.Accepted>(e.verdict)
            assertEquals(setOf(Rule.NO_ISSUER), e.verdict.firedRules)
            assertEquals(emptyList(), hits(e.verdict))
        }
    }

    @Test
    fun `walker (np2) every presented certificate counts, the leaf and one no name links included`() {
        val presented = ders(leaf, refused, stray)
        assertEvidence(
            evaluated(presented, Dataset.DENYLIST to listing(stray, leaf)),
            Rule.DENYLIST,
            PathStatus.NO_ISSUER,
            PathReason.ALL_CANDIDATES_INVALID,
            leaf,
            stray,
        )
    }

    @Test
    fun `hits run in presented order, then rule precedence, a certificate presented twice giving one`() {
        val e =
            evaluated(
                ders(leaf, stray, refused, stray),
                Dataset.CRLSET to listing(stray),
                Dataset.DENYLIST to listing(stray, refused),
            )
        assertEquals(setOf(Rule.DENYLIST, Rule.CRLSET, Rule.NO_ISSUER), e.verdict.firedRules)
        assertEquals(
            listOf(Rule.DENYLIST to stray, Rule.CRLSET to stray, Rule.DENYLIST to refused).map { (r, c) ->
                r to c.bytesHash
            },
            hits(e.verdict).map { it.rule to it.certSha256.toByteString() },
        )
    }

    @Test
    fun `walker (np3) a CRLSet serial counts under the key that signed the certificate`() {
        // The refused sub-CA's issuer is presented before it, so no next certificate is its parent.
        val presented = ders(leaf, h.intermediate, refused)

        fun under(
            parent: FixtureCert,
            child: FixtureCert,
            verifier: SignatureVerifier? = null,
        ): Evaluated {
            val listed = crlSet(TestCrlSet().record(parent.keyHash.toByteArray(), serialOf(child)))
            if (verifier == null) return evaluated(presented, listed)
            val f = fixture(presented)
            return Run(presented, snapshot = layers(listed), decide = decideOver(f, verifier = verifier)).evaluate()
        }
        for ((parent, child) in listOf(h.root to h.intermediate, h.intermediate to refused, refused to leaf)) {
            val e = under(parent, child)
            assertEvidence(e, Rule.CRLSET, PathStatus.NO_ISSUER, PathReason.ALL_CANDIDATES_INVALID, child)
            assertEquals(listOf<String?>("serials"), recordIds(e.verdict))
        }
        // A serial is unique within its issuer only: under any other key, its own included, it is not the certificate's.
        val others =
            listOf(h.root to refused, h.intermediate to leaf, h.intermediate to h.intermediate, stray to h.intermediate)
        for ((parent, child) in others) assertIs<Verdict.Accepted>(under(parent, child).verdict)
        // A presented self-signed root is no issuer of itself here, as on a path, whose terminal has no parent.
        val own = crlSet(TestCrlSet().record(h.root.keyHash.toByteArray(), serialOf(h.root)))
        assertIs<Verdict.Accepted>(evaluated(ders(leaf, refused, h.root), own).verdict)
        // A link the verifier cannot decide may be that of the issuer the certificate names, and of no other. Its INVALID
        // decides nothing either for an algorithm it may refuse, as the fixtures' own is.
        for (undecided in listOf<() -> VerifyResult>(
            { VerifyResult.UNSUPPORTED },
            { error("provider") },
            { VerifyResult.INVALID },
        )) {
            val verdict = under(refused, leaf, Undecided(setOf(leaf), undecided)).verdict
            assertEquals(setOf(Rule.CRLSET, Rule.NO_ISSUER), verdict.firedRules)
            val unnamed = under(h.intermediate, leaf, Undecided(setOf(leaf), undecided)).verdict
            assertEquals(setOf(Rule.NO_ISSUER), unnamed.firedRules)
        }
        // The other clauses need no parent, and a certificate hit by two gives both record ids.
        val both =
            TestCrlSet()
                .set("BlockedSPKIs", TestCrlSet.list(h.intermediate.keyHash.toByteArray()))
                .record(h.root.keyHash.toByteArray(), serialOf(h.intermediate))
        assertEquals(listOf<String?>("BlockedSPKIs", "serials"), recordIds(evaluated(presented, crlSet(both)).verdict))
    }

    @Test
    fun `walker (np4) a leaf the parser rejects does not hide a listed certificate presented with it`() {
        for ((der, reason) in listOf(unreadable to PathReason.STRUCTURE, oversize to PathReason.OVERSIZE)) {
            for (policy in presets) {
                val e =
                    evaluated(
                        listOf(der, stray.der, h.intermediate.der),
                        Dataset.ONECRL to listing(h.intermediate),
                        policy = policy,
                    )
                assertEvidence(e, Rule.ONECRL, PathStatus.PARSE_FAILED, reason, h.intermediate)
            }
            val clean = evaluated(listOf(der, h.intermediate.der), Dataset.ONECRL to listing(stray))
            assertIs<Verdict.Accepted>(clean.verdict)
            assertEquals(setOf(Rule.PARSE_FAILED), clean.verdict.firedRules)
            // An anchor's key is a serial's parent here too.
            val serial = crlSet(TestCrlSet().record(h.root.keyHash.toByteArray(), serialOf(h.intermediate)))
            assertEquals(
                Rule.CRLSET,
                assertIs<Verdict.Rejected>(evaluated(listOf(der, h.intermediate.der), serial).verdict).rejectingRule,
            )
        }
    }

    @Test
    fun `walker (np4) an unparsed verified leaf does not hide the listed rest of its path`() {
        val rig = EvaluatorRig(fixture(ders(h.leaf)), generation = onecrl(h.intermediate))
        val request =
            EvaluationRequest
                .Builder()
                .verifiedPath(listOf(unreadable, oversize, h.intermediate.der, h.root.der))
                .build()
        val v = assertIs<Verdict.Rejected>(rig.evaluate(request))
        assertEquals(setOf(Rule.ONECRL, Rule.PARSE_FAILED), v.firedRules)
        assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, false)), hits(v))
    }

    @Test
    fun `behind an unparsed verified leaf a serial's parent is the next certificate, no gap bridged`() {
        fun rules(
            parent: FixtureCert,
            child: FixtureCert,
            vararg rest: ByteArray,
        ): Set<Rule> {
            val (dataset, evidence) = crlSet(TestCrlSet().record(parent.keyHash.toByteArray(), serialOf(child)))
            val rig = EvaluatorRig(fixture(ders(h.leaf)), generation = layers(dataset to evidence))
            val request = EvaluationRequest.Builder().verifiedPath(listOf(unreadable, *rest)).build()
            return rig.evaluate(request).firedRules
        }
        val (x, i, a) = ders(refused, h.intermediate, h.root)
        assertEquals(setOf(Rule.CRLSET, Rule.PARSE_FAILED), rules(h.root, h.intermediate, x, i, a))
        assertEquals(setOf(Rule.PARSE_FAILED), rules(h.root, refused, x, i, a))
        assertEquals(setOf(Rule.PARSE_FAILED), rules(h.root, h.intermediate, i, oversize, a))
    }

    @Test
    fun `behind an unread leaf a certificate whose size or bytes cannot be read hides no other`() {
        val f = fixture(listOf(unreadable, stray.der, refused.der, h.intermediate.der))
        val chain =
            object : PresentedCertificates by ByteChain(f.presented) {
                override fun encodedSize(i: Int): Long = if (i == 1) error("no size") else f.presented[i].size.toLong()

                override fun parse(i: Int): CertificateParse =
                    if (i == 2) error("no bytes") else CertificateParser.parse(f.presented[i])
            }
        val snapshot = layers(Dataset.ONECRL to listing(stray, refused, h.intermediate))
        val v = Run(f.presented, snapshot = snapshot, decide = decideOver(f, chain)).evaluate().verdict
        assertEquals(setOf(Rule.ONECRL, Rule.PARSE_FAILED), v.firedRules)
        assertEquals(listOf(stray, h.intermediate).map { hit(Rule.ONECRL, it, false) }, hits(v))
    }

    @Test
    fun `step 4 with no usable platform path, as a plain Android delegate has, tests the presented certificates`() {
        val f = fixture(ders(leaf, refused, h.intermediate))
        val none = PlatformPaths { _, _ -> null }
        val failing = PlatformPaths { _, _ -> error("the platform's call fails") }
        val snapshot = layers(Dataset.ONECRL to listing(h.intermediate))
        for (paths in listOf(none, failing)) {
            val decide = decideOver(f, stepFour = StepFour("h.test", paths))
            val e = Run(f.presented, snapshot = snapshot, decide = decide).evaluate()
            assertEvidence(e, Rule.ONECRL, PathStatus.NO_ISSUER, PathReason.PLATFORM_ONLY, h.intermediate)
        }
    }

    @Test
    fun `walker (np5) an unkeyable leaf with no path is tested, and with a clean path only the path is`() {
        val uri = WalkerRowsAs.san(TestDer.tlv(0x86, TestDer.ascii("https://leaf.example/")))
        val gap =
            h.w.cert(
                "G",
                h.w.name("leaf.example"),
                refused.subject,
                h.w.leafKey(),
                refused.key,
                extensions = listOf(uri),
            )
        assertEvidence(
            evaluated(ders(gap, refused, h.intermediate), Dataset.DENYLIST to listing(h.intermediate)),
            Rule.DENYLIST,
            PathStatus.PARSE_FAILED,
            PathReason.PRODUCER_UNKEYABLE,
            h.intermediate,
        )
        val walked =
            h.w.cert(
                "G2",
                h.w.name("leaf.example"),
                h.intermediate.subject,
                h.w.leafKey(),
                h.intermediate.key,
                extensions = listOf(uri),
            )
        val v = evaluated(ders(walked, h.intermediate, stray), Dataset.DENYLIST to listing(stray)).verdict
        assertIs<Verdict.Accepted>(v)
        assertEquals(setOf(Rule.PARSE_FAILED), v.firedRules)
        assertEquals(emptyList(), hits(v))
    }

    @Test
    fun `a chain with a path is tested on its path alone, and a spent budget tests nothing`() {
        val found = evaluated(ders(h.leaf, h.intermediate, stray), Dataset.DENYLIST to listing(stray)).verdict
        assertIs<Verdict.Accepted>(found)
        assertEquals(emptySet(), found.firedRules)
        assertEquals(emptyList(), hits(found))
        val long = ders(leaf, refused, *Array(RevoktLimits.FALLBACK_MAX_PRESENTED) { stray })
        val budget = evaluated(long, Dataset.DENYLIST to listing(stray)).verdict
        assertEquals(setOf(Rule.PATH_BUDGET_EXCEEDED), budget.firedRules)
        assertEquals(emptyList(), hits(budget))
    }

    @Test
    fun `an unreadable certificate or a matcher that throws hides no other certificate's hit`() {
        val dropped =
            evaluated(
                listOf(leaf.der, unreadable, h.intermediate.der),
                Dataset.ONECRL to listing(h.intermediate),
            )
        assertEquals(setOf(Rule.ONECRL, Rule.NO_ISSUER), dropped.verdict.firedRules)
        val hash = refused.bytesHash
        val boom = PathEvidence { path, i -> if (path[i]?.bytesHash == hash) error("evidence") else emptyList() }
        val v =
            evaluated(
                ders(leaf, refused, h.intermediate),
                Dataset.DENYLIST to listing(leaf),
                Dataset.ONECRL to boom,
                Dataset.CRLSET to listing(refused, h.intermediate),
            ).verdict
        assertEquals(setOf(Rule.DENYLIST, Rule.CRLSET, Rule.NO_ISSUER, Rule.ENGINE_ERROR), v.firedRules)
        assertEquals(
            listOf(leaf, refused, h.intermediate).map { it.bytesHash },
            hits(v).map { it.certSha256.toByteString() },
        )
        assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(v).map { it.producer })
    }

    @Test
    fun `walker (np6) an unread leaf's chain past MAX_PRESENTED or MAX_PRESENTED_BYTES is PATH_BUDGET_EXCEEDED`() {
        val max = RevoktLimits.MAX_PRESENTED
        val listed = Dataset.ONECRL to listing(h.intermediate)

        fun at(
            index: Int,
            filler: ByteArray,
            leaf: ByteArray = unreadable,
        ) = evaluated(listOf(leaf) + List(index - 1) { filler } + h.intermediate.der, listed).verdict

        fun assertPast(
            v: Verdict,
            vararg rules: Rule,
        ) {
            assertIs<Verdict.Rejected>(v)
            assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, v.path.status)
            assertEquals(PathReason.EXPLORATION_BUDGET, v.path.reason)
            assertEquals(setOf(Rule.PATH_BUDGET_EXCEEDED, *rules), v.firedRules)
        }

        fun assertWithin(v: Verdict) = assertEquals(setOf(Rule.ONECRL, Rule.PARSE_FAILED), v.firedRules)
        assertWithin(at(max - 1, stray.der))
        assertPast(at(max, stray.der))
        // What is within the limits is still tested; an OVERSIZE leaf is no different, and with no evidence it ends alike.
        val kept = listOf(oversize, h.intermediate.der) + List(max - 1) { stray.der }
        assertPast(evaluated(kept, listed).verdict, Rule.ONECRL)
        assertPast(evaluated(kept).verdict)
        // A leaf that is not strict DER stays NOT_DER.
        val notDer =
            h.w.cert(
                "N",
                h.w.name("n"),
                h.w.name("m"),
                extensions = listOf(TestDer.tlv(0x31, TestDer.tlv(0x05))),
            )
        val long65 = listOf(notDer.der) + List(max) { stray.der }
        assertEquals(setOf(Rule.NOT_DER), evaluated(long65, listed).verdict.firedRules)
        // The walker-only harness has no presented cut, here as at step 3.
        val long = fixture(listOf(unreadable) + List(max - 1) { stray.der } + h.intermediate.der)
        assertIs<Verdict.Rejected>(harness(long, snapshot = layers(listed)).evaluate().verdict)
        // Bytes: four certificates at the cap fill MAX_PRESENTED_BYTES, so the fifth is past it. Those over the cap are
        // never parsed and the leaf is read already, so neither spends it.
        val big = TestDer.tlv(0x04, ByteArray(RevoktLimits.MAX_CERT_BYTES - 5))
        assertEquals(RevoktLimits.MAX_CERT_BYTES, big.size)
        assertWithin(at(4, big))
        assertPast(at(5, big))
        assertWithin(at(20, oversize))
        assertWithin(at(1, big, ByteArray(RevoktLimits.MAX_PRESENTED_BYTES.toInt() + 1)))
    }

    @Test
    fun `the evidence rules keep their exemptions, anchorCertIn matching no path, and the shadow reads the hits`() {
        val presented = ders(leaf, refused, h.intermediate)

        fun exempting(exemption: Exemption) =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exempt(Rule.ONECRL, exemption)
                .build()
        val anchor = exempting(Exemption.anchorCertIn(listOf(h.root.bytesHash.toByteArray())))
        val listed = Dataset.ONECRL to listing(h.intermediate)
        assertIs<Verdict.Rejected>(evaluated(presented, listed, policy = anchor).verdict)
        val host = exempting(Exemption.hostSuffixIn(listOf("corp.example")))
        val v = evaluated(presented, listed, policy = host, host = "a.corp.example").verdict
        assertIs<Verdict.Accepted>(v)
        assertEquals(listOf(Rule.ONECRL), v.findings.filterIsInstance<Finding.Exempted>().map { it.rule })
        val run = Run.of(fixture(presented), snapshot = layers(listed))
        val shadow = assertIs<Verdict.Rejected>(run.evaluate(keepAnswers = true).shadow(RevoktPolicy.STRICT.form))
        assertEquals(Rule.ONECRL, shadow.rejectingRule)
        assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, false)), hits(shadow))
    }

    @Test
    fun `what is read beside an unread leaf reaches the layer alone, never the exemptions or the detail`() {
        val e =
            evaluated(
                listOf(unreadable, stray.der, unreadable, h.intermediate.der),
                Dataset.ONECRL to listing(stray),
            )
        assertIs<Verdict.Rejected>(e.verdict)
        assertEquals(List(4) { null }, e.decision!!.parses)
        assertEquals(0, e.detail().candidatesDropped)
        assertEquals(listOf(hit(Rule.ONECRL, stray, false)), hits(e.verdict))
    }
}
