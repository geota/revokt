// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.AnchorSnapshot
import dev.revokt.CtStatus
import dev.revokt.Dataset
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.PathBuilderFallback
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
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.walker.AnchorOrigins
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
        host: String? = null,
    ): Verdict {
        val f = cw.fixture(listOf(bad, issuer), listOf(root))
        return Run(
            f.presented,
            policy,
            withLogs(logs),
            host = host,
            origins = cw.origins(listOf(root), if (added) listOf(root) else emptyList()),
            tlsScts = tls,
        ) { Run.decideFixture(f, null, it) }.evaluate().verdict
    }

    @Test
    fun `an added root excuses a path in date, and not one that is out of date`() {
        assertNull(ct(assertIs<Verdict.Accepted>(evaluate(i, added = true))))
        val expired = evaluate(old, added = true)
        assertEquals(finding(CtStatus.TLS_SCTS_NOT_OBSERVED), ct(expired))
        assertEquals(Rule.CT_UNVERIFIED, assertIs<Verdict.Rejected>(expired).rejectingRule)
        assertEquals(root.bytesHash, expired.path.anchorCertSha256?.toByteString(), "the verdict still names it")
        assertEquals(
            Rule.CT_NOT_MET,
            assertIs<Verdict.Rejected>(evaluate(old, added = true, tls = ByteString.EMPTY)).rejectingRule,
        )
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
        for ((list, unusable) in lists) {
            for (order in listOf(listOf(old, i), listOf(i, old))) {
                presets.forEach { assertFound(order, it, list, unusable) }
            }
        }
    }

    /** [bad] and a good leaf under [order], with [list]: the path in date is reported, and excused or judged. */
    private fun assertFound(
        order: List<FixtureCert>,
        policy: RevoktPolicy,
        list: DatasetGeneration,
        unusable: CtStatus?,
    ) {
        // An added root: CT has no say.
        val excused = search(listOf(bad) + order, policy, added = listOf(root), logs = list)
        assertNull(ct(assertIs<Verdict.Accepted>(excused.verdict)))
        assertEquals(path(bad, i, root), excused.detail().reportedPathSha256s)
        // A shipped one: the path in date is judged.
        val leaves = listOf(leaf(Sig.VERIFIED) to CtStatus.MET, bad to CtStatus.TLS_SCTS_NOT_OBSERVED)
        for ((leaf, usable) in leaves) {
            val judged = search(listOf(leaf) + order, policy, logs = list)
            val status = unusable ?: usable
            assertEquals(finding(status), ct(judged.verdict))
            assertEquals(path(leaf, i, root), judged.detail().reportedPathSha256s)
            val accepts = policy == RevoktPolicy.DEFAULT || status == CtStatus.MET
            assertEquals(accepts, judged.verdict is Verdict.Accepted, "$status")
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
            excused.verdict.path.anchorCertSha256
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
    fun `a condition and CT both read the path in date that the search reports`() {
        val shipped = listOf(root)
        val p256 = cw.ca("P", root, cw.p256())
        val expired = cw.expired { cw.cross(p256, root) }
        val invalid = listOf(Log.A1, Log.B1).map { sct(it, Sig.INVALID, timestamp = NOW) }
        val list = TestSct.extension(TestDer.tlv(0x04, TestSct.list(*invalid.toTypedArray())))
        val name = cw.w.name("leaf.example")
        val leaf = cw.w.cert("leaf", name, p256.subject, cw.w.leafKey(), p256.key, extensions = listOf(list))
        val policy = RevoktPolicy.STRICT.distrusting(P256_ISSUERS)
        val f = cw.fixture(listOf(leaf, expired, p256), shipped)

        fun evaluated(origins: AnchorOrigins) =
            Run(f.presented, policy, withLogs(logs), origins = origins) { Run.decideFixture(f, null, it) }.evaluate()

        // The root's origin, and whether P-256 is distrusted under it by an unknown value; null where it is not.
        for ((origins, rested) in listOf(
            cw.origins(shipped) to false,
            cw.origins(shipped, complete = false, added = shipped) to true,
            cw.origins(shipped, added = shipped) to null,
        )) {
            val e = evaluated(origins)
            assertEquals(path(leaf, p256, root), e.detail().reportedPathSha256s)
            // Tested in full on the path found: no DISTRUST_CONDITION_UNCHECKED, as the expired one alone would give.
            val rules = if (rested == null) emptySet() else setOf(Rule.DISTRUST_CONDITION, Rule.CT_UNVERIFIED)
            assertEquals(rules, e.verdict.firedRules)
            assertEquals(finding(CtStatus.TLS_SCTS_NOT_OBSERVED).takeIf { rested != null }, ct(e.verdict))
            val onPath =
                e.verdict.findings
                    .filterIsInstance<Finding.DistrustedCertificate>()
                    .filter { it.onReportedPath }
            assertEquals(listOfNotNull(rested), onPath.map { it.restedOnUnknown })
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
                assertEquals(setOf(rule), assertIs<Verdict.Rejected>(strict.verdict).firedRules)
                for (after in listOf(open, strict)) {
                    assertEquals(PathStatus.FOUND, after.verdict.path.status)
                    assertEquals(before.detail().reportedPathSha256s, after.detail().reportedPathSha256s)
                }
            }
        }
        // With L1 data beside the list a hit could be hidden, so a spent budget counts as it does without the list.
        val oneCrl = Dataset.ONECRL to checkNotNull(onecrl(cw.root("Listed")).datasets[Dataset.ONECRL])
        val spent = search(listOf(bad) + spending, RevoktPolicy.DEFAULT, others = arrayOf(oneCrl))
        assertEquals(setOf(Rule.PATH_BUDGET_EXCEEDED), assertIs<Verdict.Rejected>(spent.verdict).firedRules)
    }

    @Test
    fun `an exemption of a CT rule by anchor sees no anchor on a path that is out of date`() {
        val anchored = Exemption.anchorCertIn(listOf(root.bytesHash.toByteArray()))
        val ended = CtFixtures.logs(null)
        for ((rule, state) in mapOf(
            Rule.CT_NOT_MET to (logs to ByteString.EMPTY),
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
            assertEquals(rule, assertIs<Verdict.Rejected>(expired, "$rule").rejectingRule)
        }
        val all =
            RevoktPolicy.STRICT
                .newBuilder()
                .exemptAnchors(listOf(root.bytesHash.toByteArray()))
                .build()
        assertIs<Verdict.Accepted>(evaluate(i, added = false, all))
        assertIs<Verdict.Rejected>(evaluate(old, added = false, all))
    }

    @Test
    fun `an exemption by host lifts each CT rule on a path out of date for that host alone`() {
        val named = Exemption.hostIn(listOf("private.example"))
        for ((rule, state) in mapOf(
            Rule.CT_NOT_MET to (logs to ByteString.EMPTY),
            Rule.CT_UNVERIFIED to (logs to null),
            Rule.CT_LIST_UNUSABLE to (CtFixtures.logs(null) to null),
        )) {
            val (list, tls) = state
            val policy =
                RevoktPolicy.STRICT
                    .newBuilder()
                    .exempt(rule, named)
                    .build()
            assertIs<Verdict.Accepted>(evaluate(old, added = false, policy, list, tls, "private.example"), "$rule")
            for (host in listOf("other.example", null)) {
                val v = evaluate(old, added = false, policy, list, tls, host)
                assertEquals(rule, assertIs<Verdict.Rejected>(v, "$rule, $host").rejectingRule)
            }
        }
    }

    @Test
    fun `a path the fallback found after a spent budget is judged beside PATH_BUDGET_EXCEEDED`() {
        // More preload certificates of I's name and another key than one walk explores.
        val decoys = List(257) { n -> cw.w.cert("D_$n", i.subject, root.subject, signer = root.key) }
        val fallback =
            object : PathBuilderFallback {
                override fun build(
                    chainDer: List<ByteArray>,
                    anchors: AnchorSnapshot,
                    nowMillis: Long,
                ): List<ByteArray> = listOf(bad.der, i.der, root.der)
            }
        val f = cw.fixture(listOf(bad), listOf(root), preload = decoys)
        val e =
            Run(
                f.presented,
                RevoktPolicy.STRICT,
                withLogs(logs),
                origins = cw.origins(listOf(root)),
                tlsScts = ByteString.EMPTY,
            ) { Run.decideFixture(f, fallback, it) }.evaluate()
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, e.verdict.path.status)
        assertEquals(path(bad, i, root), e.detail().reportedPathSha256s)
        assertEquals(finding(CtStatus.NOT_MET), ct(e.verdict))
        assertEquals(setOf(Rule.CT_NOT_MET, Rule.PATH_BUDGET_EXCEEDED), e.verdict.firedRules)
        assertEquals(Rule.CT_NOT_MET, assertIs<Verdict.Rejected>(e.verdict).rejectingRule)
    }

    /** OneCRL that lists [listed] and throws on the issuer in date. */
    private fun throwing(vararg listed: FixtureCert): Pair<Dataset, DatasetGeneration> {
        val lists = listing(*listed)
        val evidence =
            PathEvidence { path, n ->
                check(path[n]?.bytesHash != i.bytesHash) { "matcher" }
                lists.hits(path, n)
            }
        return Dataset.ONECRL to checkNotNull(layers(Dataset.ONECRL to evidence).datasets[Dataset.ONECRL])
    }

    @Test
    fun `a path in date that could not be tested does not vouch for the expired one reported`() {
        val added = cw.root("Added")
        val expired = cw.expired { cw.cross(i, added) }
        val rejecting =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.CT_UNVERIFIED, Outcome.REJECT)
                .exempt(Rule.ONECRL, Exemption.anchorCertIn(listOf(added.bytesHash.toByteArray())))
                .build()
        for (listed in listOf(emptyList(), listOf(expired))) {
            val oneCrl = arrayOf(throwing(*listed.toTypedArray()))
            val anchors = listOf(root, added)
            val e = search(listOf(bad, expired, i), rejecting, listOf(added), anchors = anchors, others = oneCrl)
            assertEquals(path(bad, expired, added), e.detail().reportedPathSha256s)
            assertEquals(finding(CtStatus.TLS_SCTS_NOT_OBSERVED), ct(e.verdict))
            val rules =
                setOf(Rule.CT_UNVERIFIED, Rule.ENGINE_ERROR) + listOfNotNull(Rule.ONECRL.takeIf { listed.any() })
            assertEquals(rules, assertIs<Verdict.Rejected>(e.verdict).firedRules)
            // No exemption runs after a throw.
            assertEquals(emptyList(), e.verdict.findings.filterIsInstance<Finding.Exempted>())
        }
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
