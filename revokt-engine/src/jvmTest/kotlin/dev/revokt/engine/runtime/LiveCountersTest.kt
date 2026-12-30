// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.ChainSource
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.Finding
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktCounters
import dev.revokt.RevoktInternalApi
import dev.revokt.Rule
import dev.revokt.UnevaluatedReason
import dev.revokt.Verdict
import dev.revokt.engine.walker.PathDetail
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * The counting rules behind `revokt.counters()` (spec §4 `RevoktCounters`, §5.1 flow step 3a, §8 "What `OBSERVE` yields"),
 * over built verdicts: `RevoktCountersTest` (revokt-jsse) drives the same counters through the trust manager.
 */
@Timeout(60)
class LiveCountersTest {
    private val counters = LiveCounters()

    private fun snapshot(): RevoktCounters = counters.snapshot(trustManagerCount = 0)

    private fun path(
        status: PathStatus,
        reason: PathReason? = null,
        source: ChainSource = ChainSource.RECONSTRUCTED,
    ): Finding.Path =
        Finding.Path
            .Builder()
            .status(status)
            .source(source)
            .apply { reason?.let(::reason) }
            .build()

    private fun dataState(
        rules: Set<Rule> = emptySet(),
        stale: Boolean = false,
        dataset: Dataset = Dataset.CRLITE,
        pending: Boolean = false,
    ): Finding.DataState =
        Finding.DataState
            .Builder()
            .dataset(dataset)
            .firedRules(rules)
            .stale(stale)
            .pending(pending)
            .build()

    private fun exempted(rule: Rule): Finding.Exempted =
        Finding.Exempted
            .Builder()
            .rule(rule)
            .build()

    private val verifierError: Finding.VerifierError =
        Finding.VerifierError
            .Builder()
            .oid("1.2.840.10045.4.3.2")
            .message("refused")
            .build()

    /** A `Rejected` verdict on [rule], with [rules] fired and [findings]. */
    private fun rejected(
        rule: Rule,
        path: Finding.Path = path(PathStatus.FOUND),
        rules: Set<Rule> = setOf(rule),
        findings: List<Finding> = emptyList(),
        dataStates: Map<Dataset, Finding.DataState> = emptyMap(),
    ): Verdict =
        Verdict.Rejected
            .Builder()
            .rejectingRule(rule)
            .firedRules(rules)
            .findings(listOf(path) + findings)
            .path(path)
            .dataStates(dataStates)
            .build()

    private fun accepted(
        path: Finding.Path = path(PathStatus.FOUND),
        rules: Set<Rule> = emptySet(),
        findings: List<Finding> = emptyList(),
        dataStates: Map<Dataset, Finding.DataState> = emptyMap(),
    ): Verdict =
        Verdict.Accepted
            .Builder()
            .firedRules(rules)
            .findings(listOf(path) + findings)
            .path(path)
            .dataStates(dataStates)
            .build()

    private fun LiveCounters.apply(
        verdict: Verdict,
        enforcement: Enforcement = Enforcement.ENFORCE,
        detail: PathDetail? = PathDetail(),
    ) = apply(Evaluation(verdict, detail), enforcement)

    @Test
    fun `a fresh snapshot is zero-filled over every key set`() {
        val s = snapshot()
        assertEquals(0, s.evaluations)
        for (map in listOf(s.rejects, s.wouldRejects, s.shadowWouldRejects, s.fired, s.exempted)) {
            assertEquals(Rule.entries, map.keys.toList())
        }
        for (map in listOf(
            s.noData,
            s.stale,
            s.evaluationsWhilePending,
        )) {
            assertEquals(Dataset.entries, map.keys.toList())
        }
        assertEquals(PathReason.entries.filter { it.status == PathStatus.NO_ISSUER }, s.noIssuer.keys.toList())
        assertEquals(PathReason.entries.filter { it.status == PathStatus.PARSE_FAILED }, s.parseFailed.keys.toList())
        assertEquals(ChainSource.entries, s.chainSources.keys.toList())
        assertEquals(UnevaluatedReason.entries, s.unevaluated.keys.toList())
        val maps =
            listOf(
                s.rejects,
                s.wouldRejects,
                s.shadowWouldRejects,
                s.fired,
                s.exempted,
                s.noData,
                s.stale,
                s.noIssuer,
                s.parseFailed,
                s.chainSources,
                s.unevaluated,
                s.evaluationsWhilePending,
            )
        assertTrue(maps.all { m -> m.values.all { it == 0L } })
        assertEquals(RevoktCounters.Builder().build(), s, "every scalar 0 too")
    }

    @Test
    fun `rejects advance under ENFORCE only and wouldRejects under OBSERVE only, on Verdict rule`() {
        val revoked = rejected(Rule.REVOKED, rules = setOf(Rule.REVOKED, Rule.NO_SCTS))
        counters.apply(revoked, Enforcement.ENFORCE)
        counters.apply(revoked, Enforcement.ENFORCE)
        counters.apply(revoked, Enforcement.OBSERVE)
        val s = snapshot()
        assertEquals(3, s.evaluations)
        assertEquals(2, s.rejects.getValue(Rule.REVOKED))
        assertEquals(1, s.wouldRejects.getValue(Rule.REVOKED))
        assertEquals(2, s.rejects.values.sum(), "one per rejected verdict, on its rule only")
        assertEquals(1, s.wouldRejects.values.sum())
        assertEquals(3, s.fired.getValue(Rule.REVOKED))
        assertEquals(3, s.fired.getValue(Rule.NO_SCTS), "fired counts every rule, whatever its outcome")
        // An accepted verdict counts as an evaluation, never as a reject.
        counters.apply(accepted(rules = setOf(Rule.NO_SCTS)), Enforcement.ENFORCE)
        counters.apply(accepted(rules = setOf(Rule.NO_SCTS)), Enforcement.OBSERVE)
        assertEquals(5, snapshot().evaluations)
        assertEquals(s.rejects, snapshot().rejects)
        assertEquals(s.wouldRejects, snapshot().wouldRejects)
    }

    @Test
    fun `shadowWouldRejects advance under ENFORCE and OBSERVE on the shadow verdict's rule, and nothing else does`() {
        val enforced = accepted(rules = setOf(Rule.NO_SCTS))
        val shadow =
            rejected(
                Rule.NO_SCTS,
                rules = setOf(Rule.NO_SCTS, Rule.STALE),
                findings = listOf(exempted(Rule.STALE)),
                dataStates = mapOf(Dataset.CRLITE to dataState(setOf(Rule.STALE), stale = true)),
            )
        counters.apply(Evaluation(enforced, PathDetail(), shadow), Enforcement.ENFORCE)
        counters.apply(Evaluation(enforced, PathDetail(), shadow), Enforcement.OBSERVE)
        // OFF never reaches step 3a; a call under it still counts no shadow reject.
        counters.apply(Evaluation(enforced, PathDetail(), shadow), Enforcement.OFF)
        counters.apply(Evaluation(enforced, PathDetail(), accepted(rules = setOf(Rule.NO_SCTS))), Enforcement.ENFORCE)
        counters.apply(Evaluation(enforced, PathDetail(), null), Enforcement.ENFORCE)
        val s = snapshot()
        assertEquals(2, s.shadowWouldRejects.getValue(Rule.NO_SCTS))
        assertEquals(2, s.shadowWouldRejects.values.sum(), "one per rejecting shadow verdict, on its rule only")
        // The shadow verdict touches no other counter: these are the enforced verdict's alone.
        assertEquals(5, s.evaluations)
        assertEquals(0, s.rejects.values.sum() + s.wouldRejects.values.sum())
        assertEquals(mapOf(Rule.NO_SCTS to 5L), s.fired.filterValues { it > 0 })
        assertEquals(0, s.exempted.values.sum())
        assertEquals(0, s.stale.values.sum() + s.noData.values.sum())
    }

    @Test
    fun `exempted counts each Finding Exempted rule, and verifierErrors each VerifierError`() {
        counters.apply(
            accepted(
                rules = setOf(Rule.NO_ISSUER, Rule.NOT_ENROLLED),
                path = path(PathStatus.NO_ISSUER, PathReason.NO_CANDIDATE),
                findings = listOf(exempted(Rule.NO_ISSUER), exempted(Rule.NOT_ENROLLED), verifierError, verifierError),
            ),
        )
        val s = snapshot()
        assertEquals(1, s.exempted.getValue(Rule.NO_ISSUER))
        assertEquals(1, s.exempted.getValue(Rule.NOT_ENROLLED))
        assertEquals(2, s.exempted.values.sum())
        assertEquals(1, s.fired.getValue(Rule.NO_ISSUER), "an exempted rule still fired")
        assertEquals(2, s.verifierErrors)
    }

    @Test
    fun `noIssuer is keyed by the reported reason and parseFailed sums to fired PARSE_FAILED`() {
        counters.apply(rejected(Rule.NO_ISSUER, path(PathStatus.NO_ISSUER, PathReason.PLATFORM_ONLY)))
        counters.apply(rejected(Rule.NO_ISSUER, path(PathStatus.NO_ISSUER, PathReason.PLATFORM_ONLY)))
        counters.apply(rejected(Rule.NO_ISSUER, path(PathStatus.NO_ISSUER, PathReason.UNANCHORED)))
        counters.apply(accepted(path(PathStatus.PARSE_FAILED, PathReason.STRUCTURE), setOf(Rule.PARSE_FAILED)))
        counters.apply(accepted(path(PathStatus.PARSE_FAILED, PathReason.OVERSIZE), setOf(Rule.PARSE_FAILED)))
        counters.apply(
            accepted(
                path(PathStatus.PATH_BUDGET_EXCEEDED, PathReason.EXPLORATION_BUDGET),
                setOf(Rule.PATH_BUDGET_EXCEEDED),
            ),
        )
        val s = snapshot()
        assertEquals(2, s.noIssuer.getValue(PathReason.PLATFORM_ONLY))
        assertEquals(1, s.noIssuer.getValue(PathReason.UNANCHORED))
        assertEquals(s.fired.getValue(Rule.NO_ISSUER), s.noIssuer.values.sum())
        assertEquals(1, s.parseFailed.getValue(PathReason.STRUCTURE))
        assertEquals(1, s.parseFailed.getValue(PathReason.OVERSIZE))
        assertEquals(s.fired.getValue(Rule.PARSE_FAILED), s.parseFailed.values.sum())
        assertEquals(1, s.fired.getValue(Rule.PATH_BUDGET_EXCEEDED), "a budget reason is in neither map")
    }

    @Test
    fun `NOT_DER counts as its own rule, wouldRejects under OBSERVE, and never in parseFailed`() {
        val notDer = rejected(Rule.NOT_DER, path(PathStatus.NOT_DER))
        counters.apply(notDer, Enforcement.OBSERVE)
        counters.apply(notDer, Enforcement.ENFORCE)
        val s = snapshot()
        assertEquals(1, s.wouldRejects.getValue(Rule.NOT_DER))
        assertEquals(1, s.rejects.getValue(Rule.NOT_DER))
        assertEquals(2, s.fired.getValue(Rule.NOT_DER))
        assertEquals(0, s.fired.getValue(Rule.PARSE_FAILED))
        assertEquals(0, s.parseFailed.values.sum(), "NOT_DER is no PARSE_FAILED reason")
    }

    @Test
    fun `a NOT_DER that keeps an unkeyable leaf's PARSE_FAILED counts it by that reason`() {
        val rules = setOf(Rule.PARSE_FAILED, Rule.NOT_DER)
        counters.apply(rejected(Rule.PARSE_FAILED, path(PathStatus.NOT_DER), rules))
        val s = snapshot()
        assertEquals(1, s.parseFailed.getValue(PathReason.PRODUCER_UNKEYABLE))
        assertEquals(s.fired.getValue(Rule.PARSE_FAILED), s.parseFailed.values.sum())
        assertEquals(1, s.fired.getValue(Rule.NOT_DER))
        assertEquals(1, s.rejects.getValue(Rule.PARSE_FAILED), "rejects follow Verdict.rejectingRule")
    }

    @Test
    fun `the data states, chain sources and the decision's detail are counted per verdict`() {
        val noData = mapOf(Dataset.CRLITE to dataState(setOf(Rule.NO_DATA)))
        val stale = mapOf(Dataset.CRLITE to dataState(stale = true))
        counters.apply(rejected(Rule.NO_DATA, dataStates = noData), detail = PathDetail(candidatesDropped = 2))
        counters.apply(accepted(dataStates = stale), detail = PathDetail(usedFallback = true, candidatesDropped = 1))
        counters.apply(accepted(path(PathStatus.FOUND, source = ChainSource.PLATFORM)), detail = null)
        val s = snapshot()
        assertEquals(1, s.noData.getValue(Dataset.CRLITE))
        assertEquals(1, s.stale.getValue(Dataset.CRLITE), "the loud flag, not a fired rule")
        assertEquals(2, s.chainSources.getValue(ChainSource.RECONSTRUCTED))
        assertEquals(1, s.chainSources.getValue(ChainSource.PLATFORM))
        assertEquals(1, s.fallbackUsed)
        assertEquals(3, s.candidatesDropped, "a verdict with no decision adds none")
    }

    @Test
    fun `evaluationsWhilePending counts each pending dataset of a rejected verdict too, under either enforcement`() {
        val states =
            mapOf(
                Dataset.CRLITE to dataState(pending = true),
                Dataset.ONECRL to dataState(dataset = Dataset.ONECRL, pending = true),
                Dataset.CT_LOGS to dataState(dataset = Dataset.CT_LOGS),
            )
        val revoked = rejected(Rule.REVOKED, dataStates = states)
        counters.apply(revoked, Enforcement.ENFORCE)
        assertEquals(
            setOf(Dataset.CRLITE, Dataset.ONECRL),
            snapshot().evaluationsWhilePending.filterValues { it == 1L }.keys,
        )
        counters.apply(revoked, Enforcement.OBSERVE)
        val s = snapshot()
        assertEquals(1, s.rejects.getValue(Rule.REVOKED))
        assertEquals(1, s.wouldRejects.getValue(Rule.REVOKED))
        assertEquals(
            mapOf(Dataset.CRLITE to 2L, Dataset.ONECRL to 2L),
            s.evaluationsWhilePending.filterValues {
                it !=
                    0L
            },
        )
    }

    @Test
    fun `unevaluated counts by reason`() {
        counters.unevaluated(UnevaluatedReason.NOT_STARTED)
        counters.unevaluated(UnevaluatedReason.CLOSED)
        counters.unevaluated(UnevaluatedReason.CLOSED)
        counters.unevaluated(UnevaluatedReason.OFF)
        val s = snapshot()
        assertEquals(1, s.unevaluated.getValue(UnevaluatedReason.NOT_STARTED))
        assertEquals(2, s.unevaluated.getValue(UnevaluatedReason.CLOSED))
        assertEquals(1, s.unevaluated.getValue(UnevaluatedReason.OFF))
        assertEquals(0, s.evaluations)
    }

    @Test
    fun `freeze fixes every counter but unevaluated, and a second freeze keeps the first`() {
        val revoked = rejected(Rule.REVOKED)
        counters.apply(revoked)
        counters.storeFailures(2)
        counters.freeze()
        val frozen = snapshot()
        counters.apply(revoked)
        counters.apply(revoked, Enforcement.OBSERVE)
        counters.storeFailures(1)
        counters.freeze()
        counters.unevaluated(UnevaluatedReason.CLOSED)
        val after = snapshot()
        assertEquals(1, after.evaluations)
        assertEquals(1, after.rejects.getValue(Rule.REVOKED))
        assertEquals(0, after.wouldRejects.getValue(Rule.REVOKED))
        assertEquals(2, after.storeFailures)
        assertEquals(1, after.unevaluated.getValue(UnevaluatedReason.CLOSED), "unevaluated is never frozen")
        assertEquals(frozen.newBuilder().also { it.unevaluated = after.unevaluated }.build(), after)
        assertEquals(3, counters.storeFailureCount, "the live count still advances")
    }

    @Test
    fun `a snapshot keeps each map to its key set and leaves the timing field out of equality`() {
        val b = RevoktCounters.Builder()
        b.noIssuer = mapOf(PathReason.STRUCTURE to 5L, PathReason.NO_CANDIDATE to 1L)
        val s = b.build()
        assertFalse(PathReason.STRUCTURE in s.noIssuer, "a PARSE_FAILED reason is not a noIssuer key")
        assertEquals(1, s.noIssuer.getValue(PathReason.NO_CANDIDATE))
        val timed = s.newBuilder().also { it.dataWaitNanosTotal = 9 }.build()
        assertEquals(s, timed)
        assertEquals(s.hashCode(), timed.hashCode())
        assertEquals(s.toString(), timed.toString())
        assertEquals(9, timed.dataWaitNanosTotal)
        assertNotEquals(s, s.newBuilder().also { it.dataWaits = 1 }.build())
    }
}
