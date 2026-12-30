// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.DistrustCondition
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.Conditions.P256_ANYWHERE
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureCert
import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull

/**
 * The shadow when a policy has a condition (spec §4 `shadowPolicy`, §5.1 flow step 3a): it chooses its own path, from
 * the first walk's decision, with its own hits and CRLite keys, and changes nothing the enforced evaluation decided.
 */
class ShadowConditionTest {
    private val cw = ConditionWorld()
    private val a = cw.root("A", cw.p256())
    private val b = cw.root("B")
    private val i = cw.ca("I", a)

    /** The issuer again under B, with its own key, so each path has its own leaf-issuer key. */
    private val iB = cw.w.cert("I_B", i.subject, b.subject, cw.w.key(), b.key)
    private val leaf = cw.leaf(i).also { cw.w.verifies(it, iB.key) }
    private val none = RevoktPolicy.DEFAULT

    private fun run(
        enforced: RevoktPolicy,
        presented: List<FixtureCert> = listOf(leaf, i, iB),
        engine: StubEngine = StubEngine.always(CrliteQueryResult.NOT_REVOKED),
    ): Run = cw.run(presented, listOf(a, b), enforced, engine = engine)

    private fun anchor(v: Verdict): ByteString? = v.path.anchorCertSha256?.toByteString()

    @Test
    fun `each policy reports its own path, as if it were the enforced one`() {
        val conditions = listOf<DistrustCondition?>(null, P256_ISSUERS, P256_ANYWHERE)
        for (presented in listOf(listOf(leaf, i, iB), listOf(leaf, i), listOf(leaf))) {
            for (enforced in conditions) {
                for (shadow in conditions) {
                    val alone = run(none.distrusting(shadow), presented).evaluate().verdict
                    val evaluated = run(none.distrusting(enforced), presented).evaluate(keepAnswers = true)
                    val before = evaluated.verdict.toString()
                    val v = assertNotNull(evaluated.shadow(none.distrusting(shadow).form))
                    val at = "$enforced, $shadow"
                    assertEquals(alone.firedRules, v.firedRules, at)
                    assertEquals(alone.path, v.path, at)
                    assertEquals(alone.findings, v.findings, at)
                    assertEquals(
                        (alone as? Verdict.Rejected)?.rejectingRule,
                        (v as? Verdict.Rejected)?.rejectingRule,
                        at,
                    )
                    assertEquals(before, evaluated.verdict.toString(), "the enforced verdict is untouched")
                }
            }
        }
    }

    @Test
    fun `a condition in the shadow moves only the shadow's path`() {
        val evaluated = run(none).evaluate(keepAnswers = true)
        assertEquals(a.bytesHash, anchor(evaluated.verdict))
        val shadow = assertNotNull(evaluated.shadow(none.distrusting(P256_ISSUERS).form))
        assertIs<Verdict.Accepted>(shadow)
        assertEquals(b.bytesHash, anchor(shadow))
        assertEquals(listOf(distrusted(a, isIssuer = true, onReportedPath = false)), distrusted(shadow))
        assertEquals(emptyList(), distrusted(evaluated.verdict))
    }

    @Test
    fun `a key only one of the two found counts only for that one, and no key is asked about twice`() {
        val engine =
            StubEngine { if (it == iB.keyHash) CrliteQueryResult.REVOKED else CrliteQueryResult.NOT_REVOKED }
        val evaluated = run(none, engine = engine).evaluate(keepAnswers = true)
        assertIs<Verdict.Accepted>(evaluated.verdict)
        val shadow = evaluated.shadow(none.distrusting(P256_ISSUERS).form)
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(shadow).rejectingRule)
        assertEquals(listOf(i.keyHash, iB.keyHash), engine.queries.map { it.issuerSpkiHash.toByteString() })
        // The other way round: the enforced policy's key does not reach a shadow that never found it.
        val reverse = run(none.distrusting(P256_ISSUERS), engine = engine).evaluate(keepAnswers = true)
        assertIs<Verdict.Rejected>(reverse.verdict)
        assertIs<Verdict.Accepted>(reverse.shadow(none.form))
    }

    @Test
    fun `the shadow's search spends its own budget`() {
        val decoys = List(200) { cw.w.cert("J$it", i.subject, cw.w.name("Nobody $it")) }
        val f = cw.fixture(listOf(leaf, i) + decoys + iB, listOf(a, b))
        val policy = none.distrusting(P256_ISSUERS)
        val run =
            Run(f.presented, policy, layers(), origins = cw.origins(listOf(a, b))) {
                WalkerHarness.decide(f, null)
            }
        val evaluated = run.evaluate(keepAnswers = true)
        assertIs<Verdict.Accepted>(evaluated.verdict)
        assertIs<Verdict.Accepted>(evaluated.shadow(policy.form))
    }
}
