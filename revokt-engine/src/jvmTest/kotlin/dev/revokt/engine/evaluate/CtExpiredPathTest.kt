// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CtStatus
import dev.revokt.Dataset
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.ct.SctFixtures
import dev.revokt.engine.ct.SctFixtures.Log
import dev.revokt.engine.ct.SctFixtures.Scripted
import dev.revokt.engine.ct.SctFixtures.Sig
import dev.revokt.engine.ct.SctFixtures.sct
import dev.revokt.engine.evaluate.CtFixtures.ct
import dev.revokt.engine.evaluate.CtFixtures.finding
import dev.revokt.engine.evaluate.CtFixtures.withLogs
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.walker.bytesHash
import dev.revokt.testing.FixtureCert
import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

/**
 * Spec §5.7 "The decision" on walked paths: a root vouches for nothing on a path that is not in date, neither as an added
 * root nor to an exemption by anchor; and what one evaluation verified the next one finds.
 */
class CtExpiredPathTest {
    private val cw = ConditionWorld()
    private val root = cw.root("A")
    private val i = cw.ca("I", root)

    /** The issuer's certificate again, no longer valid: what a server can present to choose the root. */
    private val old = cw.expired { cw.cross(i, root) }
    private val logs: DatasetGeneration = CtFixtures.logs().copy(sourceTimestampMillis = NOW)

    private fun leaf(sig: Sig): FixtureCert {
        val scts = listOf(Log.A1, Log.A2, Log.B1).map { sct(it, sig, timestamp = NOW) }
        val list = TestSct.extension(TestDer.tlv(0x04, TestSct.list(*scts.toTypedArray())))
        return cw.w.cert("leaf", cw.w.name("leaf.example"), i.subject, cw.w.leafKey(), i.key, extensions = listOf(list))
    }

    private val bad = leaf(Sig.INVALID)

    private fun evaluate(
        issuer: FixtureCert,
        added: Boolean,
        policy: RevoktPolicy = RevoktPolicy.STRICT,
        logs: DatasetGeneration = this.logs,
        tls: ByteString? = null,
    ): Verdict {
        val f = cw.fixture(listOf(bad, issuer), listOf(root))
        return Run(
            f.presented,
            policy,
            withLogs(logs),
            origins = cw.origins(listOf(root), if (added) listOf(root) else emptyList()),
            tlsScts = tls,
        ) { Run.decideFixture(f, null, it) }.evaluate().verdict
    }

    @Test
    fun `an added root excuses a path in date, and not one that is out of date`() {
        assertNull(ct(assertIs<Verdict.Accepted>(evaluate(i, added = true))))
        val expired = evaluate(old, added = true)
        assertEquals(finding(CtStatus.TLS_SCTS_NOT_OBSERVED), ct(expired))
        assertEquals(Rule.CT_UNVERIFIED, assertIs<Verdict.Rejected>(expired).rule)
        assertEquals(root.bytesHash, expired.path.anchorSha256?.toByteString(), "the verdict still names it")
        assertEquals(Rule.CT, assertIs<Verdict.Rejected>(evaluate(old, added = true, tls = ByteString.EMPTY)).rule)
        // A path in date beside it is the one reported, where the search for one runs (onecrl.md §4 "The re-walk").
        val f = cw.fixture(listOf(bad, old, i), listOf(root))
        val oneCrl = Dataset.ONECRL to checkNotNull(onecrl(cw.root("Listed")).datasets[Dataset.ONECRL])
        for ((snapshot, excused) in listOf(withLogs(logs, oneCrl) to true, withLogs(logs) to false)) {
            val origins = cw.origins(listOf(root), listOf(root))
            val run =
                Run(f.presented, RevoktPolicy.STRICT, snapshot, origins = origins) { Run.decideFixture(f, null, it) }
            assertEquals(excused, ct(run.evaluate().verdict) == null)
        }
    }

    @Test
    fun `an exemption of a CT rule by anchor sees no anchor on a path that is out of date`() {
        val anchored = Exemption.anchorIn(listOf(root.bytesHash.toByteArray()))
        val ended = CtFixtures.logs(null)
        for ((rule, state) in mapOf(
            Rule.CT to (logs to ByteString.EMPTY),
            Rule.CT_UNVERIFIED to (logs to null),
            Rule.CT_LIST_UNUSABLE to (ended to null),
        )) {
            val (list, tls) = state
            val policy =
                RevoktPolicy.STRICT
                    .newBuilder()
                    .exempt(rule, anchored)
                    .build()
            val current = assertIs<Verdict.Accepted>(evaluate(i, added = false, policy, list, tls), "$rule")
            assertEquals(listOf(rule), current.findings.filterIsInstance<Finding.Exempted>().map { it.rule })
            val expired = evaluate(old, added = false, policy, list, tls)
            assertEquals(rule, assertIs<Verdict.Rejected>(expired, "$rule").rule)
        }
        val all =
            RevoktPolicy.STRICT
                .newBuilder()
                .exemptAnchors(listOf(root.bytesHash.toByteArray()))
                .build()
        assertIs<Verdict.Accepted>(evaluate(i, added = false, all))
        assertIs<Verdict.Rejected>(evaluate(old, added = false, all))
        // One that does not ask about the anchor still lifts it.
        val any =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(Rule.CT_UNVERIFIED) { true }
                .build()
        assertIs<Verdict.Accepted>(evaluate(old, added = false, any))
    }

    @Test
    fun `the next evaluation finds the signatures this one verified`() {
        val good = leaf(Sig.VERIFIED)
        val scripted = Scripted()
        val spkis =
            SctFixtures.logs.values
                .map { it.spki }
                .toSet()
        val rig =
            EvaluatorRig(
                cw.fixture(listOf(good, i), listOf(root)),
                RevoktPolicy.STRICT,
                withLogs(logs),
                verifier = { walk ->
                    object : SignatureVerifier by walk {
                        override fun verify(
                            sigAlg: ByteArray,
                            spki: ByteArray,
                            message: ByteArray,
                            signature: ByteArray,
                        ): VerifyResult =
                            (
                                if (spki.toByteString() in
                                    spkis
                                ) {
                                    scripted
                                } else {
                                    walk
                                }
                            ).verify(sigAlg, spki, message, signature)
                    }
                },
            )
        val request = EvaluationRequest.Builder().presented(listOf(good, i).map { it.der }).build()
        repeat(2) {
            assertEquals(finding(CtStatus.MET), ct(assertIs<Verdict.Accepted>(rig.evaluate(request))))
            assertEquals(3, scripted.calls.size, "run $it")
        }
    }
}
