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
import dev.revokt.PathStatus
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
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.evaluate.CtFixtures.ct
import dev.revokt.engine.evaluate.CtFixtures.finding
import dev.revokt.engine.evaluate.CtFixtures.withLogs
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.walker.RewalkEnd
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
 * root nor to an exemption by anchor; a source of the list looks for a path in date beside it (B247); and what one evaluation verified the next one finds.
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
    }

    /** [presented] with CT's source alone: no L1/L2 data, condition or dates. Null [logs] is no source. */
    private fun search(
        presented: List<FixtureCert>,
        policy: RevoktPolicy,
        added: List<FixtureCert> = emptyList(),
        logs: DatasetGeneration? = this.logs,
        verifier: Scripted = Scripted(),
        anchors: List<FixtureCert> = listOf(root),
        vararg others: Pair<Dataset, DatasetGeneration>,
    ): Evaluated {
        val f = cw.fixture(presented, anchors)
        return Run(
            f.presented,
            policy,
            withLogs(logs, *others),
            origins = cw.origins(anchors, added),
            verifier = verifier,
        ) { Run.decideFixture(f, null, it) }.evaluate(keepAnswers = true)
    }

    private fun path(vararg certs: FixtureCert): List<ByteString> = certs.map { it.bytesHash }

    /** A list, none though a source was asked, and one too old to use. */
    private val lists: Map<DatasetGeneration, CtStatus?> =
        mapOf(
            logs to null,
            CtFixtures.logs(null) to CtStatus.LIST_UNUSABLE,
            logs.copy(sourceTimestampMillis = NOW - 70L * 24 * 3600 * 1000) to CtStatus.LIST_UNUSABLE,
        )
    private val presets = listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)

    @Test
    fun `a source of the list finds the path in date beside an expired one`() {
        val good = leaf(Sig.VERIFIED)
        for ((list, unusable) in lists) {
            for (policy in presets) {
                for (order in listOf(listOf(old, i), listOf(i, old))) {
                    // An added root: CT has no say.
                    val excused = search(listOf(bad) + order, policy, added = listOf(root), logs = list)
                    assertNull(ct(assertIs<Verdict.Accepted>(excused.verdict)))
                    assertEquals(path(bad, i, root), excused.detail().reportedPathSha256s)
                    // A shipped one: the path in date is judged.
                    for ((leaf, usable) in listOf(good to CtStatus.MET, bad to CtStatus.TLS_SCTS_NOT_OBSERVED)) {
                        val judged = search(listOf(leaf) + order, policy, logs = list)
                        val status = unusable ?: usable
                        assertEquals(finding(status), ct(judged.verdict))
                        assertEquals(path(leaf, i, root), judged.detail().reportedPathSha256s)
                        val accepts = policy == RevoktPolicy.DEFAULT || status == CtStatus.MET
                        assertEquals(accepts, judged.verdict is Verdict.Accepted, "$status")
                    }
                }
            }
        }
    }

    @Test
    fun `the issuer and the root of the path found are the ones judged`() {
        val b = cw.root("B")
        val good = leaf(Sig.VERIFIED)
        // Expired under the shipped A with another key, in date under the added B.
        val other = cw.expired { cw.w.cert("I_A", i.subject, root.subject, cw.w.key(), root.key) }
        val current = cw.cross(i, b)
        cw.w.verifies(good, other.key)
        val anchors = listOf(root, b)
        val excused =
            search(
                listOf(good, other, current),
                RevoktPolicy.STRICT,
                listOf(b),
                CtFixtures.logs(null),
                anchors = anchors,
            )
        assertNull(ct(assertIs<Verdict.Accepted>(excused.verdict)))
        assertEquals(
            b.bytesHash,
            excused.verdict.path.anchorSha256
                ?.toByteString(),
        )
        // B shipped: the SCTs are checked over the current issuer's key alone.
        val (found, alone) = Scripted() to Scripted()
        search(listOf(good, other, current), RevoktPolicy.STRICT, verifier = found, anchors = anchors)
        search(listOf(good, current), RevoktPolicy.STRICT, verifier = alone, anchors = anchors)
        assertEquals(3, found.calls.size)
        assertEquals(alone.calls.map { it.message }, found.calls.map { it.message })
    }

    @Test
    fun `a shadow that alone rejects for CT sees the path in date`() {
        val conditioned =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .distrustWhen(P256_ISSUERS)
                .build()
        // The second chooses its own path for the shadow, which the list alone then searches for.
        for (enforced in listOf(RevoktPolicy.DEFAULT, conditioned)) {
            for (list in lists.keys) {
                val evaluated = search(listOf(bad, old, i), enforced, added = listOf(root), logs = list)
                assertIs<Verdict.Accepted>(evaluated.verdict)
                val shadow = assertIs<Verdict.Accepted>(evaluated.shadow(RevoktPolicy.STRICT.form))
                assertNull(ct(shadow))
            }
        }
    }

    @Test
    fun `no search runs when the first path is in date, or with no source of the list`() {
        for (list in lists.keys) {
            val current = search(listOf(bad, i, old), RevoktPolicy.STRICT, logs = list).detail()
            assertNull(current.rewalkEnd)
            assertEquals(1, current.pathsFound)
            assertEquals(2, search(listOf(bad, old, i), RevoktPolicy.STRICT, logs = list).detail().pathsFound)
        }
        val none = search(listOf(bad, old, i), RevoktPolicy.STRICT, logs = null).detail()
        assertNull(none.rewalkEnd)
        assertEquals(path(bad, old, root), none.reportedPathSha256s)
    }

    @Test
    fun `a search that finds no path in date or spends its budget adds no rule but CT's`() {
        val again = cw.expired { cw.w.cert("I_2", i.subject, root.subject, i.key, root.key) }
        // 20 expired certificates of I under a filler CA and 20 of that CA: more than 256 explorations.
        val spending =
            cw.expired {
                val fill = cw.ca("Fill", root)
                List(20) { n -> cw.w.cert("X_$n", i.subject, fill.subject, i.key, fill.key) } +
                    List(20) { n -> cw.w.cert("F_$n", fill.subject, root.subject, fill.key, root.key) }
            }
        for ((issuers, end) in listOf(listOf(old, again) to RewalkEnd.COMPLETE, spending to RewalkEnd.BUDGET)) {
            for ((list, unusable) in lists) {
                val rule = if (unusable == null) Rule.CT_UNVERIFIED else Rule.CT_LIST_UNUSABLE
                val before = search(listOf(bad) + issuers, RevoktPolicy.STRICT, logs = null)
                assertIs<Verdict.Accepted>(before.verdict)
                val open = search(listOf(bad) + issuers, RevoktPolicy.DEFAULT, logs = list)
                assertEquals(end, open.detail().rewalkEnd)
                assertIs<Verdict.Accepted>(open.verdict, "$end")
                val strict = search(listOf(bad) + issuers, RevoktPolicy.STRICT, added = listOf(root), logs = list)
                assertEquals(setOf(rule), assertIs<Verdict.Rejected>(strict.verdict).rules)
                for (after in listOf(open, strict)) {
                    assertEquals(PathStatus.FOUND, after.verdict.path.status)
                    assertEquals(before.detail().reportedPathSha256s, after.detail().reportedPathSha256s)
                }
            }
        }
        // With L1 data beside the list a hit could be hidden, so a spent budget counts as it does without the list.
        val oneCrl = Dataset.ONECRL to checkNotNull(onecrl(cw.root("Listed")).datasets[Dataset.ONECRL])
        val spent = search(listOf(bad) + spending, RevoktPolicy.DEFAULT, others = arrayOf(oneCrl))
        assertEquals(setOf(Rule.PATH_BUDGET_EXCEEDED), assertIs<Verdict.Rejected>(spent.verdict).rules)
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
