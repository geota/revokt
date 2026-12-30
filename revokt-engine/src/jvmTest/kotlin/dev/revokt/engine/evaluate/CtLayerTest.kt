// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.CtStatus
import dev.revokt.CtUnjudged
import dev.revokt.EngineErrorProducer
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.Layer
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.ct.SctFixtures
import dev.revokt.engine.ct.SctFixtures.DAY
import dev.revokt.engine.ct.SctFixtures.Log
import dev.revokt.engine.ct.SctFixtures.Sig
import dev.revokt.engine.ct.SctFixtures.leaf
import dev.revokt.engine.ct.SctFixtures.onPath
import dev.revokt.engine.ct.SctFixtures.sct
import dev.revokt.engine.evaluate.CtFixtures.Root
import dev.revokt.engine.evaluate.CtFixtures.ct
import dev.revokt.engine.evaluate.CtFixtures.finding
import dev.revokt.engine.evaluate.CtFixtures.logs
import dev.revokt.engine.evaluate.CtFixtures.path
import dev.revokt.engine.evaluate.CtFixtures.withLogs
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.walker.PathDecision
import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

/** Spec §5.7 "The decision": each row, and each pair of neighbouring rows where both hold, the earlier one answering. */
class CtLayerTest {
    private val good = leaf(listOf(sct(Log.A1), sct(Log.B1)))
    private val bad = leaf(listOf(sct(Log.A1, Sig.INVALID), sct(Log.B1, Sig.INVALID)))
    private val none = leaf(null)

    /** The caller saw the TLS extension: it had [scts], or was not sent. */
    private fun seen(vararg scts: ByteArray): ByteString =
        if (scts.isEmpty()) ByteString.EMPTY else TestSct.list(*scts).toByteString()

    private fun evaluate(
        decision: PathDecision,
        snapshot: GenerationSnapshot = withLogs(),
        tls: ByteString? = null,
        policy: RevoktPolicy = RevoktPolicy.STRICT,
        clock: () -> Long = { SctFixtures.NOW },
    ): Verdict =
        Run(
            listOf(decision.parses.first()?.der ?: ByteArray(1)),
            policy,
            snapshot,
            origins = CtFixtures.origins,
            clock = clock,
            tlsScts = tls,
        ) { decision }.evaluate().verdict

    /** [v] has the CT finding [status], and fires [rule] alone. */
    private fun assertCt(
        v: Verdict,
        rule: Rule?,
        status: CtStatus,
        vararg unjudged: CtUnjudged,
    ) {
        assertEquals(finding(status, *unjudged), ct(v))
        assertEquals(setOfNotNull(rule), v.firedRules)
        assertEquals(rule, (v as? Verdict.Rejected)?.rejectingRule)
    }

    private fun assertSilent(
        v: Verdict,
        at: String,
    ) {
        assertNull(ct(v), at)
        assertEquals(emptySet(), v.firedRules, at)
        assertIs<Verdict.Accepted>(v, at)
    }

    @Test
    fun `with no path or no clock nothing is said, and the other rules speak`() {
        val noPath = evaluate(decision(PathStatus.NO_ISSUER))
        assertNull(ct(noPath))
        assertEquals(setOf(Rule.NO_ISSUER), noPath.firedRules)
        val noClock = evaluate(path(bad), clock = { error("no clock") })
        assertNull(ct(noClock))
        assertEquals(setOf(Rule.ENGINE_ERROR), noClock.firedRules)
    }

    @Test
    fun `an MTC path, an added root, no source and a pending first list each say nothing, whatever the SCTs`() {
        for ((name, leaf) in mapOf("good" to good, "bad" to bad, "none" to none)) {
            for (tls in listOf(null, seen())) {
                val mtc = evaluate(path(leaf, mtc = true), tls = tls)
                assertNull(ct(mtc), name)
                assertEquals(setOf(Rule.MTC_UNCHECKED), mtc.firedRules, name)
                assertSilent(evaluate(path(leaf, Root.ADDED), tls = tls), "added, $name")
                assertSilent(evaluate(path(leaf), withLogs(null), tls), "no source, $name")
                assertSilent(evaluate(path(leaf), withLogs(logs(null, pending = true)), tls), "pending, $name")
            }
        }
        // Rows 2 and 3 answer before the missing list does.
        val ended = withLogs(logs(null))
        assertEquals(setOf(Rule.MTC_UNCHECKED), evaluate(path(bad, mtc = true), ended).firedRules)
        assertSilent(evaluate(path(bad, Root.ADDED), ended), "added, no list")
    }

    @Test
    fun `only a root known to be added is excused`() {
        for (root in listOf(Root.SHIPPED, Root.UNKNOWN, Root.PRELOAD)) {
            assertEquals(setOf(Rule.CT_NOT_MET), evaluate(path(bad, root), tls = seen()).firedRules, "$root")
        }
    }

    @Test
    fun `no list once the start ended, or one 70 days old, is CT_LIST_UNUSABLE before any SCT is read`() {
        assertCt(evaluate(path(good), withLogs(logs(null))), Rule.CT_LIST_UNUSABLE, CtStatus.LIST_UNUSABLE)
        val limit = 70 * DAY
        for (leaf in listOf(good, bad)) {
            val old = evaluate(path(leaf), withLogs(logs(ageMillis = limit)), seen())
            assertCt(old, Rule.CT_LIST_UNUSABLE, CtStatus.LIST_UNUSABLE)
        }
        assertCt(evaluate(path(good), withLogs(logs(ageMillis = limit - 1))), null, CtStatus.MET)
        // A list on disk that is too old is not a first list still to come.
        val oldPending = withLogs(logs(ageMillis = limit, pending = true))
        assertCt(evaluate(path(good), oldPending), Rule.CT_LIST_UNUSABLE, CtStatus.LIST_UNUSABLE)
    }

    @Test
    fun `SCTs that meet the policy are MET, beside ones not judged and whether or not TLS was observed`() {
        val odd = leaf(listOf(sct(Log.A1), sct(Log.B1), sct(Log.ODD_KEY)))
        for (tls in listOf(null, seen(), seen(sct(Log.A2, Sig.INVALID)))) {
            assertCt(evaluate(path(good), tls = tls), null, CtStatus.MET)
            assertCt(evaluate(path(odd), tls = tls), null, CtStatus.MET, CtUnjudged.LOG_KEY)
        }
        assertCt(evaluate(path(none), tls = seen(sct(Log.A1), sct(Log.B1))), null, CtStatus.MET)
    }

    @Test
    fun `SCTs that would meet it if judged are SCT_NOT_JUDGED, also when TLS was not observed`() {
        val together = leaf(listOf(sct(Log.A1, Sig.UNSUPPORTED), sct(Log.ODD_KEY)))
        for (tls in listOf(null, seen())) {
            val v = evaluate(path(together), tls = tls)
            assertCt(v, Rule.CT_UNVERIFIED, CtStatus.SCT_NOT_JUDGED, CtUnjudged.LOG_KEY, CtUnjudged.VERIFIER)
        }
        val unread = evaluate(path(good, issuer = null), tls = seen())
        assertCt(unread, Rule.CT_UNVERIFIED, CtStatus.SCT_NOT_JUDGED, CtUnjudged.ISSUER)
        val stuffed = leaf(List(32) { sct(Log.A1, Sig.INVALID, nonce = it) } + sct(Log.A1) + sct(Log.B1))
        val spent = evaluate(path(stuffed), tls = seen())
        assertCt(spent, Rule.CT_UNVERIFIED, CtStatus.SCT_NOT_JUDGED, CtUnjudged.BUDGET)
    }

    @Test
    fun `invented SCTs are CT where TLS was observed and CT_UNVERIFIED where it was not`() {
        val allowsOutage =
            RevoktPolicy.STRICT
                .newBuilder()
                .rule(Rule.CT_LIST_UNUSABLE, Outcome.ALLOW)
                .build()
        val oneOpen = leaf(listOf(sct(Log.A1, Sig.INVALID), sct(Log.ODD_KEY)))
        for (policy in listOf(RevoktPolicy.STRICT, allowsOutage)) {
            for (leaf in listOf(bad, none, leaf(listOf(sct(Log.A1), sct(Log.A2))))) {
                assertCt(evaluate(path(leaf), tls = seen(), policy = policy), Rule.CT_NOT_MET, CtStatus.NOT_MET)
                val unseen = evaluate(path(leaf), policy = policy)
                assertCt(unseen, Rule.CT_UNVERIFIED, CtStatus.TLS_SCTS_NOT_OBSERVED)
            }
            // One SCT not judged that could not make up for the rest changes neither.
            val seen = evaluate(path(oneOpen), tls = seen(), policy = policy)
            assertCt(seen, Rule.CT_NOT_MET, CtStatus.NOT_MET, CtUnjudged.LOG_KEY)
            val unseen = evaluate(path(oneOpen), policy = policy)
            assertCt(unseen, Rule.CT_UNVERIFIED, CtStatus.TLS_SCTS_NOT_OBSERVED, CtUnjudged.LOG_KEY)
        }
        // A TLS list that does not read was observed all the same.
        assertCt(
            evaluate(path(none), tls = "junk".encodeToByteArray().toByteString()),
            Rule.CT_NOT_MET,
            CtStatus.NOT_MET,
        )
    }

    @Test
    fun `DEFAULT reports what it finds and accepts`() {
        val cases =
            mapOf(
                Rule.CT_NOT_MET to evaluate(path(bad), tls = seen(), policy = RevoktPolicy.DEFAULT),
                Rule.CT_UNVERIFIED to evaluate(path(bad), policy = RevoktPolicy.DEFAULT),
                Rule.CT_LIST_UNUSABLE to evaluate(path(bad), withLogs(logs(null)), policy = RevoktPolicy.DEFAULT),
            )
        for ((rule, v) in cases) {
            assertIs<Verdict.Accepted>(v)
            assertEquals(setOf(rule), v.firedRules)
        }
    }

    /** The leaf alone, whose read number [failing] throws. */
    private inner class FailingRead(
        private val failing: Int,
    ) : AbstractList<ParsedCertificate?>() {
        var reads = 0
        override val size = 1

        override fun get(index: Int): ParsedCertificate = if (++reads == failing) error("read") else good
    }

    @Test
    fun `a throw as CT reads or hashes the leaf is the boundary's error beside a CRLite rejection`() {
        fun evaluated(
            parses: FailingRead,
            snapshot: GenerationSnapshot,
        ) = Run(
            listOf(good.der),
            RevoktPolicy.STRICT,
            snapshot,
            StubEngine.always(CrliteQueryResult.REVOKED),
            origins = CtFixtures.origins,
            clock = { SctFixtures.NOW },
        ) { path(good, parses = parses) }.evaluate()
        // The first read is the judge's, the second the hash's.
        for (failing in 1..2) {
            val parses = FailingRead(failing)
            val v = assertIs<Verdict.Rejected>(evaluated(parses, withLogs()).verdict)
            assertEquals(failing, parses.reads)
            assertEquals(setOf(Rule.REVOKED, Rule.ENGINE_ERROR), v.firedRules)
            assertEquals(Rule.REVOKED, v.rejectingRule)
            assertEquals(EngineErrorProducer.BOUNDARY, engineErrors(v).single().producer)
            assertNull(ct(v))
        }
        // With no source of the list, or no list to use, nothing is hashed.
        for (logs in listOf(null, logs(null))) {
            val parses = FailingRead(1)
            assertEquals(
                setOf(Rule.REVOKED),
                evaluated(parses, withLogs(logs)).verdict.firedRules - Rule.CT_LIST_UNUSABLE,
            )
            assertEquals(0, parses.reads)
        }
    }

    @Test
    fun `an exemption of the two non-answers does not cover CT_NOT_MET, which needs its own`() {
        val root = onPath(Root.UNKNOWN.name).bytesHash.toByteArray()
        val anchors =
            RevoktPolicy.STRICT
                .newBuilder()
                .exemptPrivateCa(root.toByteString())
                .build()
        assertIs<Verdict.Accepted>(evaluate(path(bad, Root.UNKNOWN), policy = anchors))
        assertIs<Verdict.Accepted>(evaluate(path(bad, Root.UNKNOWN), withLogs(logs(null)), policy = anchors))
        assertIs<Verdict.Rejected>(evaluate(path(bad, Root.UNKNOWN), tls = seen(), policy = anchors))
        val own = anchors.newBuilder().exempt(Rule.CT_NOT_MET, Exemption.anchorCertIn(listOf(root))).build()
        assertIs<Verdict.Accepted>(evaluate(path(bad, Root.UNKNOWN), tls = seen(), policy = own))
        assertIs<Verdict.Rejected>(evaluate(path(bad), tls = seen(), policy = own), "another root")
    }

    @Test
    fun `the verifier's failures are one finding each and no ENGINE_ERROR, and any other throw is one`() {
        val scts = listOf(sct(Log.A1, Sig.THROWS), sct(Log.A2, Sig.THROWS), sct(Log.B1, Sig.UNSUPPORTED))
        val open = evaluate(path(leaf(scts)), tls = seen())
        assertCt(open, Rule.CT_UNVERIFIED, CtStatus.SCT_NOT_JUDGED, CtUnjudged.VERIFIER)
        val oid = "1.2.840.10045.4.3.2"
        assertEquals(listOf(Finding.VerifierError.of(oid, "scripted", Layer.CT)), verifierErrors(open))
        assertEquals(listOf(unsupported(oid, depended = true)), unsupported(open))
        val met = evaluate(path(leaf(listOf(sct(Log.A1), sct(Log.B1), sct(Log.B2, Sig.UNSUPPORTED)))))
        assertEquals(listOf(unsupported(oid, depended = false)), unsupported(met))

        val broken = evaluate(path(leaf = null), tls = seen())
        assertNull(ct(broken))
        assertEquals(setOf(Rule.ENGINE_ERROR), broken.firedRules)
        assertEquals(EngineErrorProducer.BOUNDARY, engineErrors(broken).single().producer)
    }

    private fun verifierErrors(v: Verdict) = v.findings.filterIsInstance<Finding.VerifierError>()

    private fun unsupported(v: Verdict) = v.findings.filterIsInstance<Finding.UnsupportedAlgorithm>()

    private fun unsupported(
        oid: String,
        depended: Boolean,
    ): Finding.UnsupportedAlgorithm =
        Finding.UnsupportedAlgorithm
            .Builder()
            .oid(oid)
            .where(Layer.CT)
            .outcomeDepended(depended)
            .build()
}
