// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt

import dev.revokt.engine.evaluate.snapshot
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.FakeFallback
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.assertPath
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.fixture
import dev.revokt.engine.walker.notUsed
import dev.revokt.engine.walker.unsupported
import dev.revokt.testing.Honest
import dev.revokt.testing.SymOids
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * A server can turn a walker reason into `UNSUPPORTED_ALGORITHM` (#196 F1, #225, spec §5.1 decision step 6): a related
 * non-anchor counts its own unsupported signature OID before its link is verified, as mozilla::pkix runs
 * CheckIssuerIndependentProperties before VerifySignedData, and the leaf's own OID is deferred until it has an issuer
 * candidate. `[L]` is `NO_ISSUER(NO_CANDIDATE)`; `[L, D]`, where D verifies the leaf under a recovered key and signs
 * itself with an unsupported OID under an issuer no candidate matches, and `[L, J]`, where J does not verify the leaf,
 * are `NO_ISSUER(UNSUPPORTED_ALGORITHM)`. Both are the one rule `NO_ISSUER` (#225), so the label changes only the
 * diagnostic: the verdict is the same under every preset and every exemption. On a trust-manager binding
 * (`platformOnly`) every one of them is `NO_ISSUER(PLATFORM_ONLY)`, so `platformOnly()` matches whatever the label
 * would have been.
 */
@OptIn(RevoktTestingApi::class)
class UnsupportedAlgorithmLabelTest {
    private val h = Honest()

    private val d =
        h.w
            .cert("D", h.intermediate.subject, h.w.name("Nowhere"), sigOid = SymOids.UNSUPPORTED_SIGNATURE)
            .also { h.w.verifies(h.leaf, it.key) }

    private val leafOnly =
        h.fixture("relabel", "[L]", listOf(h.leaf), ExpectedWalk.notFound(NoIssuerReason.NO_CANDIDATE))

    private val withD =
        h.fixture(
            "relabel",
            "[L, D]",
            listOf(h.leaf, d),
            ExpectedWalk
                .notFound(
                    NoIssuerReason.UNANCHORED,
                ).copy(unsupportedOids = setOf(SymOids.UNSUPPORTED_SIGNATURE)),
        )

    /** J is named like the leaf's issuer and signs itself with an unsupported OID, but no link verifies the leaf. */
    private val withJ =
        h.w.cert("J", h.intermediate.subject, h.w.name("Nowhere"), sigOid = SymOids.UNSUPPORTED_SIGNATURE).let { j ->
            h.fixture(
                "relabel",
                "[L, J]",
                listOf(h.leaf, j),
                ExpectedWalk
                    .notFound(NoIssuerReason.ALL_CANDIDATES_INVALID)
                    .copy(unsupportedOids = setOf(SymOids.UNSUPPORTED_SIGNATURE), verifications = 1),
            )
        }

    /** A leaf whose own signature OID is unsupported: its OID is deferred until it has an issuer candidate. */
    private val leaf2 =
        h.w.cert(
            "L2",
            h.w.name("leaf.example"),
            h.intermediate.subject,
            sigOid = SymOids.UNSUPPORTED_SIGNATURE,
            key = h.w.leafKey(),
        )

    private val leaf2Only =
        h.fixture("deferral", "[L2]", listOf(leaf2), ExpectedWalk.notFound(NoIssuerReason.NO_CANDIDATE))

    private val leaf2WithIssuer =
        h.fixture(
            "deferral",
            "[L2, I]",
            listOf(leaf2, h.intermediate),
            ExpectedWalk
                .notFound(NoIssuerReason.ALL_CANDIDATES_INVALID)
                .copy(unsupportedOids = setOf(SymOids.UNSUPPORTED_SIGNATURE), verifications = 1),
        )

    // §9 (ak)–(an), §5.1 step 6: failure and a disabled fallback differ only in the FallbackNotUsed reason.
    private fun assertNoIssuer(
        f: WalkerFixture,
        label: PathReason,
    ) {
        val fallbacks = listOf(FakeFallback.fails() to FallbackReason.FAILED, null to FallbackReason.DISABLED)
        val binding = label == PathReason.PLATFORM_ONLY
        for ((fallback, why) in fallbacks) {
            val decision = WalkerHarness.decide(f, fallback, platformOnly = binding)
            val at = "$f $why $label"
            assertPath(decision, at) {
                status(PathStatus.NO_ISSUER).reason(label).walkerReason(f.walk.reason)
            }
            val oids = if (f.walk.unsupportedOids.isEmpty()) emptyList() else listOf(unsupported(!binding))
            assertEquals(oids + notUsed(why), decision.findings, at)
        }
    }

    @Test
    fun `walker (ak) a related non-verifying candidate counts its own unsupported OID, as pkix checks it first`() {
        WalkerHarness.check(withJ)
        assertNoIssuer(withJ, PathReason.UNSUPPORTED_ALGORITHM)
    }

    @Test
    fun `walker (al) the leaf's own unsupported OID counts only once an issuer candidate was found`() {
        WalkerHarness.check(leaf2Only)
        WalkerHarness.check(leaf2WithIssuer)
        assertNoIssuer(leaf2Only, PathReason.NO_CANDIDATE)
        assertNoIssuer(leaf2WithIssuer, PathReason.UNSUPPORTED_ALGORITHM)
    }

    @Test
    fun `walker (am) a related store anchor's own unsupported OID never counts`() {
        // A is named like the leaf's issuer and signs itself with an unsupported OID; no link verifies the leaf.
        val anchor =
            h.w.cert(
                "A",
                h.intermediate.subject,
                h.intermediate.subject,
                sigOid = SymOids.UNSUPPORTED_SIGNATURE,
            )
        val f =
            h.w.fixture(
                "relabel",
                "[L], anchor A",
                listOf(h.leaf),
                listOf(h.root, anchor),
                ExpectedWalk.notFound(NoIssuerReason.ALL_CANDIDATES_INVALID).copy(verifications = 1),
            )
        WalkerHarness.check(f)
        assertNoIssuer(f, PathReason.ALL_CANDIDATES_INVALID)
    }

    @Test
    fun `walker (an) an unrelated certificate is no candidate, so its own unsupported OID is never recorded`() {
        // U is not related to the leaf but verifies it, and signs itself with an unsupported OID.
        val u =
            h.w
                .cert("U", h.w.name("Other"), h.w.name("Nowhere"), sigOid = SymOids.UNSUPPORTED_SIGNATURE)
                .also { h.w.verifies(h.leaf, it.key) }
        val f =
            h.fixture(
                "relabel",
                "[L, U]",
                listOf(h.leaf, u),
                ExpectedWalk.notFound(NoIssuerReason.NO_CANDIDATE).copy(verifications = 0, candidatesExplored = 0),
            )
        WalkerHarness.check(f)
        assertNoIssuer(f, PathReason.NO_CANDIDATE)
    }

    @Test
    fun `walker (ak, part) only D's own unsupported OID is recorded, even without a candidate for D`() {
        WalkerHarness.check(leafOnly)
        WalkerHarness.check(withD)
    }

    @Test
    fun `walker (ak) the leaf alone is NO_CANDIDATE and the leaf with D is UNSUPPORTED_ALGORITHM`() {
        assertNoIssuer(leafOnly, PathReason.NO_CANDIDATE)
        assertNoIssuer(withD, PathReason.UNSUPPORTED_ALGORITHM)
    }

    @Test
    fun `walker (ak) every label has the same verdict under every preset and a NO_ISSUER exemption`() {
        val corp = Exemption.hostSuffixIn(listOf("example"))
        val policies =
            listOf(
                "DEFAULT" to RevoktPolicy.DEFAULT,
                "STRICT" to RevoktPolicy.STRICT,
                "STRICT, NO_ISSUER exempt" to
                    RevoktPolicy.STRICT
                        .newBuilder()
                        .exempt(Rule.NO_ISSUER, corp)
                        .build(),
                "DEFAULT, NO_ISSUER raised" to
                    RevoktPolicy.DEFAULT
                        .newBuilder()
                        .rule(Rule.NO_ISSUER, Outcome.REJECT)
                        .build(),
            )
        for ((name, policy) in policies) {
            val alone = verdict(leafOnly, policy)
            if (policy === RevoktPolicy.STRICT) assertIs<Verdict.Rejected>(alone)
            assertEquals(setOf(Rule.NO_ISSUER), alone.firedRules, name)
            for (relabelled in listOf(verdict(withD, policy), verdict(withJ, policy))) {
                assertEquals(setOf(Rule.NO_ISSUER), relabelled.firedRules, name)
                assertEquals(alone::class, relabelled::class, "$name: one verdict for every label")
                if (alone is Verdict.Rejected) {
                    assertEquals(Rule.NO_ISSUER, alone.rejectingRule, name)
                    assertEquals(Rule.NO_ISSUER, assertIs<Verdict.Rejected>(relabelled).rejectingRule, name)
                }
            }
        }
        val exempted =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(Rule.NO_ISSUER, corp)
                .build()
        assertEquals(listOf(Rule.NO_ISSUER), exemptedRules(verdict(withD, exempted)))
        assertEquals(listOf(Rule.NO_ISSUER), exemptedRules(verdict(withJ, exempted)))
        assertEquals(listOf(Rule.NO_ISSUER), exemptedRules(verdict(leafOnly, exempted)))
    }

    @Test
    fun `walker (ak, part) a binding reports NO_ISSUER(PLATFORM_ONLY) for every label`() {
        for (f in listOf(leafOnly, withD, withJ, leaf2Only, leaf2WithIssuer)) {
            assertNoIssuer(f, PathReason.PLATFORM_ONLY)
        }
    }

    @Test
    fun `walker (ak, part) hostSuffixIn and platformOnly exempt every label under STRICT`() {
        val corp = Exemption.hostSuffixIn(listOf("example")) and Exemption.platformOnly()
        val policy =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(Rule.NO_ISSUER, corp)
                .build()
        for (f in listOf(leafOnly, withD, withJ, leaf2Only, leaf2WithIssuer)) {
            val v = verdict(f, policy, platformOnly = true)
            assertIs<Verdict.Accepted>(v, "$f")
            assertEquals(setOf(Rule.NO_ISSUER), v.firedRules, "$f")
            assertEquals(listOf(Rule.NO_ISSUER), exemptedRules(v), "$f")
            assertIs<Verdict.Rejected>(verdict(f, RevoktPolicy.STRICT, platformOnly = true), "$f: not exempt")
        }
    }

    private fun verdict(
        f: WalkerFixture,
        policy: RevoktPolicy,
        platformOnly: Boolean = false,
    ): Verdict =
        EvaluatorRig(
            f,
            policy,
            snapshot(),
            decidePresented = { chain, index, anchors, c ->
                val context = DecideContext(c.verifier, c.probe, c.crossCallMemo, c.fallback, c.nowMillis, platformOnly)
                decide(chain, index, anchors, context)
            },
        ).presented(f.presented, host = "www.example")

    private fun exemptedRules(v: Verdict): List<Rule> = v.findings.filterIsInstance<Finding.Exempted>().map { it.rule }
}
