// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EvaluatorRig
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.policy.firedRule
import dev.revokt.engine.preload.PreloadIndex
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.fixture
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.Honest
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Spec §7.4 "The `NOT_ENROLLED` split" (decision step 8; test-plan.md `EnrolmentSplitTest`): while the index the
 * evaluation read holds a preload set, an engine's `NOT_ENROLLED` for a key among the preload keys fires `NOT_ENROLLED`,
 * for any other key `ISSUER_UNKNOWN_TO_MOZILLA`, never both for one key; with no set held `NOT_ENROLLED` fires. Every
 * evaluation runs through the evaluator over the walker's index, so the set is the one the index holds. The upki leg is
 * revokt-engine-upki's `UpkiEnrolmentSplitTest`.
 */
@OptIn(RevoktTestingApi::class)
class EnrolmentSplitTest {
    private val h = Honest()

    /** A leaf issued directly by the snapshot root: its issuer key is the root's, which the collection never holds. */
    private val direct: FixtureCert =
        h.w.cert("D", h.w.name("direct.example"), h.root.subject, key = h.w.leafKey(), signer = h.root.key)

    private val honest =
        h.fixture(
            "honest",
            presented = listOf(h.leaf, h.intermediate),
            walk = ExpectedWalk.found(h.path),
        )

    private val rooted =
        h.fixture(
            "direct",
            presented = listOf(direct),
            walk = ExpectedWalk.found(listOf(direct, h.root)),
        )

    /** A CA certificate under a key no path here has: in the preload, it makes no evaluated key a preload key. */
    private val unrelated: FixtureCert = h.junk(1).single()

    private fun pem(c: FixtureCert): ByteArray =
        (
            "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(c.der) +
                "\n-----END CERTIFICATE-----\n"
        ).encodeToByteArray()

    /** The index of a published intermediates generation whose preload set is [certs]. */
    private fun preload(vararg certs: FixtureCert): PreloadIndex {
        val set = PreloadSet.build("1800000000000", certs.map(::pem), 1L shl 20)
        assertEquals(certs.size, set.certificates.size, "every fixture certificate is kept")
        val generation =
            DatasetGeneration(
                set.generationId,
                Freshness.LAST_VERIFIED_POLL,
                false,
                NOW,
                null,
                false,
                true,
                signedTimestampMillis = 1_800_000_000_000,
                preload = set,
            )
        return PreloadIndex.of(generation)
    }

    /**
     * The verdict over [f] under [policy] with the engine answering [answer], the index holding [held] (none: no
     * `INTERMEDIATES` generation); [keys], when given, are the decision's leaf-issuer keys in place of the walk's one.
     */
    private fun verdict(
        held: PreloadIndex?,
        f: WalkerFixture = honest,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        answer: CrliteQueryResult = CrliteQueryResult.NOT_ENROLLED,
        keys: List<ByteString>? = null,
    ): Verdict {
        val rig =
            EvaluatorRig(
                f,
                policy,
                engine = StubEngine.always(answer),
                decidePresented = { chain, index, snapshot, context ->
                    val real = decide(chain, index, snapshot, context)
                    if (keys == null) real else withKeys(real, keys)
                },
            )
        rig.indexed = AnchorSnapshots.withPreload(checkNotNull(rig.indexed), held)
        return rig.presented(f.presented)
    }

    private fun withKeys(
        real: PathDecision,
        keys: List<ByteString>,
    ): PathDecision =
        PathDecision(
            path =
                real.path
                    .newBuilder()
                    .issuerSpkiSha256s(keys.map { it.toByteArray() })
                    .build(),
            detail = real.detail,
            issuerKeys = keys,
            serial = real.serial,
            scts = real.scts,
            findings = real.findings,
            parses = real.parses,
            reportedPath = real.reportedPath,
        )

    private fun crliteResults(v: Verdict): List<CrliteQueryResult> =
        v.findings.filterIsInstance<Finding.Crlite>().map { it.result }

    @Test
    fun `a NOT_ENROLLED key among the preload keys fires NOT_ENROLLED alone`() {
        val v = verdict(preload(h.intermediate, unrelated))
        assertEquals(setOf(Rule.NOT_ENROLLED), v.firedRules)
        assertEquals(listOf(CrliteQueryResult.NOT_ENROLLED), crliteResults(v))
    }

    @Test
    fun `a NOT_ENROLLED key outside the preload keys fires ISSUER_UNKNOWN_TO_MOZILLA alone`() {
        val v = verdict(preload(unrelated))
        assertEquals(setOf(Rule.ISSUER_UNKNOWN_TO_MOZILLA), v.firedRules)
        // The engine's answer is reported as it was: the split is a rule, not another answer.
        assertEquals(listOf(CrliteQueryResult.NOT_ENROLLED), crliteResults(v))
    }

    @Test
    fun `a preload set with no certificate leaves every key outside the preload keys`() {
        assertEquals(setOf(Rule.ISSUER_UNKNOWN_TO_MOZILLA), verdict(preload()).firedRules)
    }

    @Test
    fun `with no INTERMEDIATES generation NOT_ENROLLED fires`() {
        assertEquals(setOf(Rule.NOT_ENROLLED), verdict(null).firedRules)
    }

    @Test
    fun `a leaf issued directly by a snapshot root fires ISSUER_UNKNOWN_TO_MOZILLA`() {
        val v = verdict(preload(h.intermediate), f = rooted)
        assertEquals(listOf(h.root.keyHash), v.path.issuerSpkiSha256s.map { it.toByteString() })
        assertEquals(setOf(Rule.ISSUER_UNKNOWN_TO_MOZILLA), v.firedRules)
    }

    @Test
    fun `two evaluated keys, one of each, fire both rules, each on its own key`() {
        val keys = listOf(h.intermediate.keyHash, unrelated.keyHash)
        val v = verdict(preload(h.intermediate), keys = keys)
        assertEquals(setOf(Rule.NOT_ENROLLED, Rule.ISSUER_UNKNOWN_TO_MOZILLA), v.firedRules)
        // Each key alone fires its own rule, so neither rule comes from the other key.
        assertEquals(setOf(Rule.NOT_ENROLLED), verdict(preload(h.intermediate), keys = keys.take(1)).firedRules)
        assertEquals(
            setOf(Rule.ISSUER_UNKNOWN_TO_MOZILLA),
            verdict(preload(h.intermediate), keys = keys.drop(1)).firedRules,
        )
    }

    @Test
    fun `STRICT rejects either rule, DEFAULT allows both, and exemptAnchors exempts both under that anchor`() {
        val keys = listOf(h.intermediate.keyHash, unrelated.keyHash)
        val held = preload(h.intermediate)
        for (one in keys) {
            val strict = verdict(held, policy = RevoktPolicy.STRICT, keys = listOf(one))
            assertIs<Verdict.Rejected>(strict, "$one")
        }
        val strict = assertIs<Verdict.Rejected>(verdict(held, policy = RevoktPolicy.STRICT, keys = keys))
        assertEquals(Rule.NOT_ENROLLED, strict.rejectingRule, "NOT_ENROLLED precedes ISSUER_UNKNOWN_TO_MOZILLA")
        val default = verdict(held, keys = keys)
        assertIs<Verdict.Accepted>(default)
        assertEquals(setOf(Rule.NOT_ENROLLED, Rule.ISSUER_UNKNOWN_TO_MOZILLA), default.firedRules)
        val privateCa =
            RevoktPolicy.STRICT
                .newBuilder()
                .exemptAnchors(listOf(h.root.bytesHash.toByteArray()))
                .build()
        val exempted = verdict(held, policy = privateCa, keys = keys)
        assertIs<Verdict.Accepted>(exempted, "$exempted")
        val names = exempted.findings.filterIsInstance<Finding.Exempted>().map { it.rule }
        assertEquals(listOf(Rule.NOT_ENROLLED, Rule.ISSUER_UNKNOWN_TO_MOZILLA), names)
    }

    @Test
    fun `the split touches NOT_ENROLLED only - every other answer fires its own rule with a set held`() {
        val held = preload(unrelated)
        for (answer in CrliteQueryResult.entries - CrliteQueryResult.NOT_ENROLLED) {
            assertEquals(
                setOfNotNull(answer.firedRule(true)),
                verdict(held, answer = answer).firedRules,
                "$answer",
            )
        }
    }

    @Test
    fun `the INTERMEDIATES data state is the held set's generation, and no rule fires for it under the presets`() {
        val held = preload(h.intermediate)
        val v = verdict(held)
        val state = v.dataStates.getValue(Dataset.INTERMEDIATES)
        assertEquals(held.generationId, state.generationId)
        assertTrue(state.firedRules.isEmpty(), "${state.firedRules}")
    }
}
