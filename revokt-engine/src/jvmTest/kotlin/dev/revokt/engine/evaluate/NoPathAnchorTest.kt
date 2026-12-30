// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.crlset.TestCrlSet
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.ByteChain
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.CertId
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureOids
import dev.revokt.testing.SymVerifier
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * onecrl.md §4 "With no path", walker fixture (np7): a listed anchor that was not presented counts when it issued a
 * presented certificate, or may have where nothing decides it ([NoPathLayerTest] has the other fixtures).
 */
class NoPathAnchorTest : NoPathFixtures() {
    @Test
    fun `walker (np7) a listed anchor that was not presented rejects when it issued a presented certificate`() {
        val sub = refusedUnder(h.root)
        val end = below(sub)
        val other = h.w.root("R2", "Other Root")
        val anchors = listOf(other, h.root)
        for (policy in presets) {
            for ((dataset, rule) in listOf(
                Dataset.DENYLIST to Rule.DENYLIST,
                Dataset.ONECRL to Rule.ONECRL,
                Dataset.CRLSET to Rule.CRLSET,
            )) {
                val e = evaluated(ders(end, sub), dataset to listing(h.root), policy = policy, anchors = anchors)
                assertEvidence(e, rule, PathStatus.NO_ISSUER, PathReason.ALL_CANDIDATES_INVALID, h.root)
            }
        }
        // A listed anchor that issued nothing presented is only in the store.
        val unrelated = evaluated(ders(end, sub), Dataset.DENYLIST to listing(other), anchors = anchors).verdict
        assertIs<Verdict.Accepted>(unrelated)
        assertEquals(emptyList(), hits(unrelated))
        // Presented as well, it is one hit, in presented order; not presented, it follows the presented ones.
        val both = Dataset.DENYLIST to listing(h.root, sub)
        for ((presented, order) in listOf(
            ders(end, h.root, sub) to listOf(h.root, sub),
            ders(end, sub) to listOf(sub, h.root),
        )) {
            val v = evaluated(presented, both, anchors = anchors).verdict
            assertEquals(order.map { it.bytesHash }, hits(v).map { it.certSha256.toByteString() })
        }
        // No serial clause applies to it, as to a found path's terminal.
        val serial = crlSet(TestCrlSet().record(h.root.keyHash.toByteArray(), serialOf(h.root)))
        assertIs<Verdict.Accepted>(evaluated(ders(end, sub), serial, anchors = anchors).verdict)
    }

    @Test
    fun `walker (np7) an anchor's own signature is found on a certificate the parser rejects, the leaf included`() {
        // An extnValue the parser does not read, though a strict-DER clause names it: only the leaf is NOT_DER for it.
        val shape = TestDer.seq(TestDer.oid("1.2.3.4"), TestDer.tlv(0xa4, TestDer.tlv(0x04)))
        val sub = refusedUnder(h.root, extensions = listOf(shape))
        assertIs<CertificateParse.Failed>(CertificateParser.parse(sub.der))
        val listed = Dataset.ONECRL to listing(h.root)
        val e = evaluated(ders(below(sub), sub), listed)
        assertEvidence(e, Rule.ONECRL, PathStatus.NO_ISSUER, PathReason.NO_CANDIDATE, h.root)
        val behind = evaluated(listOf(unreadable, sub.der), listed)
        assertEvidence(behind, Rule.ONECRL, PathStatus.PARSE_FAILED, PathReason.STRUCTURE, h.root)
        // The serial read as a string: STRUCTURE with no strict-DER clause.
        val tbs = TestDer.seq(TestDer.tlv(0x05))
        val rsa = h.w.root("RSA", "RSA Root", h.w.key(FixtureOids.RSA_KEY))
        val links = h.w.ok + (CertId.of(tbs) to rsa.key.id)

        fun signedBy(oid: String) =
            TestDer.seq(tbs, TestDer.seq(TestDer.oid(oid)), TestDer.tlv(0x03, TestDer.bytes(0, 1)))
        val bare = signedBy(FixtureOids.SHA256_RSA)
        val named = Dataset.ONECRL to listing(rsa)
        assertEvidence(
            evaluated(listOf(bare), named, anchors = listOf(rsa), links = links),
            Rule.ONECRL,
            PathStatus.PARSE_FAILED,
            PathReason.STRUCTURE,
            rsa,
        )
        // INVALID rules an anchor out for an algorithm every verifier evaluates, not for one it may refuse, and a key of
        // another family is ruled out for both.
        val ec = h.w.root("EC", "EC Root", h.w.key(FixtureOids.EC_KEY))
        for ((oid, expected) in listOf(FixtureOids.SHA256_RSA to false, SHA1_RSA to true)) {
            for ((anchor, fires) in listOf(rsa to expected, ec to false)) {
                val v = evaluated(listOf(signedBy(oid)), Dataset.ONECRL to listing(anchor), anchors = listOf(rsa, ec))
                assertEquals(fires, Rule.ONECRL in v.verdict.firedRules, "$oid under ${anchor.label}")
            }
        }
        // Undecided, it names no issuer that could be compared, so a listed anchor counts.
        val f = fixture(listOf(bare))
        for (answer in listOf<() -> VerifyResult>({ VerifyResult.UNSUPPORTED }, { error("provider") })) {
            val asked =
                object : SignatureVerifier by SymVerifier(emptySet(), emptySet()) {
                    override fun verify(
                        sigAlg: ByteArray,
                        spki: ByteArray,
                        message: ByteArray,
                        signature: ByteArray,
                    ): VerifyResult = answer()
                }
            val run = Run(f.presented, snapshot = layers(listed), decide = decideOver(f, verifier = asked))
            assertEquals(setOf(Rule.ONECRL, Rule.PARSE_FAILED), run.evaluate().verdict.firedRules)
        }
    }

    @Test
    fun `walker (np7) beside a certificate that cannot be split, any listed anchor counts`() {
        val other = h.w.root("R2", "Other Root")
        val listed = Dataset.ONECRL to listing(other)
        val sub = refusedUnder(h.root)
        val anchors = listOf(h.root, other)
        for (bytes in listOf(unreadable, oversize, ByteArray(0))) {
            val e = evaluated(listOf(below(sub).der, sub.der, bytes), listed, anchors = anchors)
            assertEvidence(e, Rule.ONECRL, PathStatus.NO_ISSUER, PathReason.ALL_CANDIDATES_INVALID, other)
        }
        for ((leaf, reason) in listOf(unreadable to PathReason.STRUCTURE, oversize to PathReason.OVERSIZE)) {
            assertEvidence(
                evaluated(listOf(leaf, sub.der), listed, anchors = anchors),
                Rule.ONECRL,
                PathStatus.PARSE_FAILED,
                reason,
                other,
            )
        }
        // One whose read throws is no different; with nothing listed nothing fires.
        val f = fixture(ders(below(sub), sub, stray), anchors)
        val chain =
            object : PresentedCertificates by ByteChain(f.presented) {
                override fun parse(i: Int): CertificateParse =
                    if (i == 2) error("no bytes") else CertificateParser.parse(f.presented[i])

                override fun bytes(i: Int): ByteArray = if (i == 2) error("no bytes") else f.presented[i]
            }
        val thrown = Run(f.presented, snapshot = layers(listed), decide = decideOver(f, chain)).evaluate().verdict
        assertEquals(setOf(Rule.ONECRL, Rule.NO_ISSUER), thrown.firedRules)
        val clean = evaluated(listOf(unreadable, sub.der), Dataset.ONECRL to listing(stray), anchors = anchors)
        assertIs<Verdict.Accepted>(clean.verdict)
    }

    @Test
    fun `walker (np7) an undecided signature counts for the anchor the certificate names, under a key that fits it`() {
        val rsa = h.w.root("RSA", "Named", h.w.key(FixtureOids.RSA_KEY))
        val ec = h.w.root("EC", "Named", h.w.key(FixtureOids.EC_KEY))
        val elsewhere = h.w.root("E", "Elsewhere", h.w.key(FixtureOids.RSA_KEY))
        val pss = h.w.root("PSS", "Named", h.w.key(PSS_OID))
        val invalid = { VerifyResult.INVALID }
        val unsupported = { VerifyResult.UNSUPPORTED }
        for ((oid, answer, undecided) in listOf(
            Triple(FixtureOids.SHA256_RSA, unsupported, true),
            Triple(FixtureOids.SHA256_RSA, { error("provider") }, true),
            // The verifier evaluates this one, so the key it is INVALID under did not make it.
            Triple(FixtureOids.SHA256_RSA, invalid, false),
            // SHA-1, and PSS without parameters: refused, not evaluated.
            Triple(SHA1_RSA, invalid, true),
            Triple(PSS_OID, invalid, true),
            // id-MLDSA65-ECDSA-P256-SHA512: only a key under that OID makes it, so no anchor with an RSA or EC key did.
            Triple("1.3.6.1.5.5.7.6.45", unsupported, false),
        )) {
            val sub = refusedUnder(rsa, oid)
            val f = fixture(ders(below(sub), sub), listOf(rsa, pss, ec, elsewhere))
            // No verifier evaluates anything under an id-RSASSA-PSS key.
            for ((listed, expected) in listOf(rsa to undecided, pss to true, ec to false, elsewhere to false)) {
                val decide = decideOver(f, verifier = Undecided(setOf(sub), answer))
                val run = Run(f.presented, snapshot = layers(Dataset.DENYLIST to listing(listed)), decide = decide)
                assertEquals(expected, Rule.DENYLIST in run.evaluate().verdict.firedRules, "$oid under ${listed.label}")
            }
        }
    }

    @Test
    fun `walker (np7) one decision verifies at most MAX_EXPLORED links, and past them a link is undecided`() {
        val strays =
            List(
                RevoktLimits.FALLBACK_MAX_PRESENTED - 2,
            ) { h.w.cert("S$it", h.w.name("Stray $it"), h.w.name("Nobody")) }
        // Under RSA keys and algorithm, INVALID would rule the issuer out: past the bound a link is undecided instead.
        val issuer = h.w.root("RSA", "Issuer", h.w.key(FixtureOids.RSA_KEY))
        val sub = refusedUnder(issuer, FixtureOids.SHA256_RSA)
        val unrelated =
            List(
                RevoktLimits.MAX_EXPLORED / RevoktLimits.FALLBACK_MAX_PRESENTED + 1,
            ) { h.w.root("U$it", "Unrelated $it", h.w.key(FixtureOids.RSA_KEY)) }
        val f = fixture(ders(below(sub), sub) + strays.map { it.der }, unrelated + issuer)

        fun rejected(vararg listed: FixtureCert): Pair<Boolean, Int> {
            val counting = Undecided(emptySet()) { error("none") }
            val snapshot = layers(Dataset.DENYLIST to listing(*listed))
            val v =
                Run(
                    f.presented,
                    snapshot = snapshot,
                    decide = decideOver(f, verifier = counting),
                ).evaluate().verdict
            return (v is Verdict.Rejected) to counting.calls
        }
        // The walk's own verifications, which every run makes, are apart.
        val (_, walk) = rejected(stray).also { assertEquals(false, it.first) }
        val spent = walk + RevoktLimits.MAX_EXPLORED
        assertEquals(false to spent, rejected(*unrelated.toTypedArray()))
        assertEquals(true to spent, rejected(*unrelated.toTypedArray(), issuer))
    }

    @Test
    fun `walker (np7) past the bound an unread certificate counts for every listed anchor whose key fits`() {
        val unread =
            TestDer.seq(
                TestDer.seq(TestDer.tlv(0x05)),
                TestDer.seq(TestDer.oid(FixtureOids.SHA256_RSA)),
                BITS,
            )
        val past = 3
        val rsa =
            List(RevoktLimits.MAX_EXPLORED + past) { h.w.root("U$it", "Unrelated $it", h.w.key(FixtureOids.RSA_KEY)) }
        val ec = List(past) { h.w.root("E$it", "Unrelated EC $it", h.w.key(FixtureOids.EC_KEY)) }

        fun hitsOf(anchors: List<FixtureCert>) =
            hits(
                evaluated(
                    listOf(unread),
                    Dataset.DENYLIST to listing(*anchors.toTypedArray()),
                    anchors = anchors,
                ).verdict,
            ).map { it.certSha256.toByteString() }
        // No key verifies it: each anchor within the bound is ruled out, and none past it is.
        assertEquals(emptyList(), hitsOf(rsa.drop(past) + ec))
        val hit = hitsOf(rsa + ec)
        assertEquals(past, hit.size)
        assertTrue(ec.none { it.bytesHash in hit }, "an EC key cannot have made it")
    }

    @Test
    fun `walker (np7) a repeated certificate is verified once, so it does not spend the bound`() {
        // Named as the anchor that signed the sub-CA is, under another key: only a verification tells them apart.
        val rsa = h.w.root("RSA", "Named", h.w.key(FixtureOids.RSA_KEY))
        val namesake = h.w.root("RSA2", "Named", h.w.key(FixtureOids.RSA_KEY))
        val unrelated =
            List(RevoktLimits.MAX_EXPLORED / 4) { h.w.root("U$it", "Unrelated $it", h.w.key(FixtureOids.RSA_KEY)) }
        val ec = h.w.root("EC", "Unrelated EC", h.w.key(FixtureOids.EC_KEY))
        val sub = refusedUnder(rsa, FixtureOids.SHA256_RSA)
        val broken =
            TestDer.seq(
                TestDer.seq(TestDer.tlv(0x05)),
                TestDer.seq(TestDer.oid(FixtureOids.SHA256_RSA)),
                BITS,
            )
        val copies = RevoktLimits.FALLBACK_MAX_PRESENTED / 2 - 1
        val presented = ders(below(sub), sub) + List(copies) { sub.der } + List(copies) { broken }

        fun calls(vararg listed: FixtureCert): Int {
            val counting = Undecided(emptySet()) { error("none") }
            val f = fixture(presented, unrelated + namesake + rsa + ec)
            val snapshot = layers(Dataset.DENYLIST to listing(*listed))
            val v =
                Run(
                    f.presented,
                    snapshot = snapshot,
                    decide = decideOver(f, verifier = counting),
                ).evaluate().verdict
            assertIs<Verdict.Accepted>(v, "the namesake issued nothing")
            return counting.calls
        }
        // The leaf, the sub-CA and the broken certificate, each under each key. An EC key cannot have made the RSA
        // signatures of the last two; the leaf's fixture algorithm has no family.
        val none = calls(stray)
        assertEquals(3 * (unrelated.size + 1), calls(*unrelated.toTypedArray(), namesake) - none)
        assertEquals(1, calls(ec) - none)
    }
}
