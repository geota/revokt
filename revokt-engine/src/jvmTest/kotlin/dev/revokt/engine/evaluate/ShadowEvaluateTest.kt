// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EngineErrorProducer
import dev.revokt.Exemption
import dev.revokt.ExemptionContext
import dev.revokt.Finding
import dev.revokt.PathStatus
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.Honest
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The shadow policy's re-run of decision steps 7 and 8 (`Evaluated.shadow`; spec §4 `shadowPolicy`, §5.1 flow step 3a,
 * §5.5): over the enforced evaluation's path, CRLite answers, generation snapshot and clock read, under the shadow's own
 * data rules, outcomes and exemptions and its own boundary; skipped when the enforced boundary caught a throw. The
 * handshake wiring (counters, events) is `HandshakeEvaluationTest`, and the `Revokt` setter `ShadowPolicyTest`.
 */
@Timeout(60)
class ShadowEvaluateTest {
    private val h = Honest()
    private val honest =
        h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))

    /** `STRICT` with [rule]'s exemption [exemption]. */
    private fun strictExempting(
        rule: Rule,
        exemption: Exemption,
    ): RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .exempt(rule, exemption)
            .build()

    @Test
    fun `the shadow re-runs steps 7 and 8 over the same CRLite answers, with no second walk or engine query`() {
        val engine = StubEngine.always(CrliteQueryResult.NO_SCTS)
        var decides = 0
        val run =
            Run(honest.presented, RevoktPolicy.DEFAULT, engine = engine) { now ->
                decides++
                Run.decideFixture(honest, null, now)
            }
        val evaluated = run.evaluate()
        assertIs<Verdict.Accepted>(evaluated.verdict)
        val queries = engine.queries.size
        val shadow = assertNotNull(evaluated.shadow(RevoktPolicy.STRICT.form))
        assertEquals(Rule.NO_SCTS, assertIs<Verdict.Rejected>(shadow).rule)
        assertEquals(queries, engine.queries.size, "no second engine query")
        assertEquals(1, decides, "no second walk")
        assertEquals(evaluated.verdict.path, shadow.path)
        assertEquals(evaluated.verdict.crlite, shadow.crlite)
        assertEquals(evaluated.verdict.generationEpoch, shadow.generationEpoch)
        assertIs<Verdict.Accepted>(evaluated.verdict, "the enforced verdict is untouched")
    }

    @Test
    fun `the shadow computes its own data rules from the same snapshot, under its own staleness and datasets`() {
        // 31 days old: DEFAULT never fires STALE, STRICT rejects it at 30 days.
        val stale = Run.of(honest, RevoktPolicy.DEFAULT, snapshot(generation(31 * DAY))).evaluate()
        assertIs<Verdict.Accepted>(stale.verdict)
        assertEquals(
            emptySet(),
            stale.verdict.dataStates
                .getValue(Dataset.CRLITE)
                .rules,
        )
        val strict = assertNotNull(stale.shadow(RevoktPolicy.STRICT.form))
        assertEquals(Rule.STALE, assertIs<Verdict.Rejected>(strict).rule)
        assertEquals(setOf(Rule.STALE), strict.dataStates.getValue(Dataset.CRLITE).rules)
        // No CRLite generation: an enforced policy requiring nothing accepts, a shadow requiring CRLITE fires NO_DATA.
        val nothingRequired =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .build()
        val none = Run.of(honest, nothingRequired, snapshot(null)).evaluate()
        assertIs<Verdict.Accepted>(none.verdict)
        assertEquals(emptyMap(), none.verdict.dataStates)
        val required = assertNotNull(none.shadow(RevoktPolicy.DEFAULT.form))
        assertEquals(Rule.NO_DATA, assertIs<Verdict.Rejected>(required).rule)
        assertEquals(setOf(Rule.NO_DATA), required.dataStates.getValue(Dataset.CRLITE).rules)
    }

    @Test
    fun `a shadow exemption sees the enforced evaluation's clock read and host, and exempts in the shadow only`() {
        val seen = ArrayList<ExemptionContext>()
        val run =
            Run.of(
                honest,
                RevoktPolicy.DEFAULT,
                engine = StubEngine.always(CrliteQueryResult.NO_SCTS),
                host = "example.com",
            )
        val evaluated = run.evaluate()
        val shadow =
            evaluated.shadow(
                strictExempting(Rule.NO_SCTS) {
                    seen += it
                    true
                }.form,
            )
        assertIs<Verdict.Accepted>(shadow)
        assertEquals(listOf(Rule.NO_SCTS), shadow.findings.filterIsInstance<Finding.Exempted>().map { it.rule })
        assertEquals(NOW, seen.single().nowMillis)
        assertEquals("example.com", seen.single().host)
        assertTrue(evaluated.verdict.findings.none { it is Finding.Exempted })
    }

    @Test
    fun `ShadowPolicyTest a throwing shadow exemption is not exempt plus a shadow-only EngineError`() {
        val evaluated =
            Run.of(honest, RevoktPolicy.DEFAULT, engine = StubEngine.always(CrliteQueryResult.NO_SCTS)).evaluate()
        val shadow =
            assertNotNull(
                evaluated.shadow(strictExempting(Rule.NO_SCTS) { error("consumer exemption") }.form),
            )
        assertIs<Verdict.Rejected>(shadow)
        assertEquals(setOf(Rule.NO_SCTS, Rule.ENGINE_ERROR), shadow.rules)
        assertTrue(shadow.findings.none { it is Finding.Exempted }, "not exempt")
        assertEquals(listOf(EngineErrorProducer.EXEMPTION), engineErrors(shadow).map { it.producer })
        assertIs<Verdict.Accepted>(evaluated.verdict)
        assertEquals(emptyList(), engineErrors(evaluated.verdict), "the enforced verdict is unchanged")
        assertEquals(setOf(Rule.NO_SCTS), evaluated.verdict.rules)
    }

    @Test
    fun `a throw inside the shadow's boundary is the shadow's EngineError(BOUNDARY), the enforced verdict untouched`() {
        var chains = 0
        val evaluated =
            evaluate(
                EvaluationInput(honest.presented, null, snapshot(), RevoktPolicy.DEFAULT.form),
                NamedEngine(StubEngine.always(CrliteQueryResult.NO_SCTS)),
                { NOW },
                { now -> Run.decideFixture(honest, null, now) },
                chainOf = { _, _ ->
                    chains++
                    error("chain build")
                },
            )
        assertEquals(0, chains, "DEFAULT runs no exemption, so the enforced evaluation built no chain")
        val shadow = assertNotNull(evaluated.shadow(strictExempting(Rule.NO_SCTS) { true }.form))
        assertEquals(1, chains)
        assertEquals(setOf(Rule.NO_SCTS, Rule.ENGINE_ERROR), shadow.rules)
        assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(shadow).map { it.producer })
        assertTrue(shadow.findings.none { it is Finding.Exempted })
        assertIs<Verdict.Accepted>(evaluated.verdict)
        assertEquals(emptyList(), engineErrors(evaluated.verdict))
    }

    @Test
    fun `the shadow is skipped, null, when the enforced verdict carries EngineError(BOUNDARY)`() {
        val walkThrows =
            Run(honest.presented, RevoktPolicy.DEFAULT) { error("walker") }.evaluate()
        val clockThrows =
            Run(honest.presented, RevoktPolicy.DEFAULT, clock = { error("clock") }) { now ->
                Run.decideFixture(honest, null, now)
            }.evaluate()
        val engineThrows =
            Run.of(honest, RevoktPolicy.DEFAULT, engine = StubEngine { error("engine") }).evaluate()
        val exemptionBoundary =
            evaluate(
                EvaluationInput(
                    honest.presented,
                    null,
                    snapshot(),
                    strictExempting(Rule.NO_SCTS) { true }.form,
                ),
                NamedEngine(StubEngine.always(CrliteQueryResult.NO_SCTS)),
                { NOW },
                { now -> Run.decideFixture(honest, null, now) },
                chainOf = { _, _ -> error("chain build") },
            )
        for (evaluated in listOf(walkThrows, clockThrows, engineThrows, exemptionBoundary)) {
            assertTrue(
                engineErrors(evaluated.verdict).any { it.producer == EngineErrorProducer.BOUNDARY },
                "${evaluated.verdict}",
            )
            assertNull(evaluated.shadow(RevoktPolicy.STRICT.form))
        }
        assertEquals(PathStatus.NOT_WALKED, walkThrows.verdict.path.status)
    }

    @Test
    fun `an enforced exemption's throw is no boundary error, so the shadow still runs`() {
        val throwing = strictExempting(Rule.NO_SCTS) { error("enforced exemption") }
        val evaluated =
            Run.of(honest, throwing, engine = StubEngine.always(CrliteQueryResult.NO_SCTS)).evaluate()
        assertEquals(listOf(EngineErrorProducer.EXEMPTION), engineErrors(evaluated.verdict).map { it.producer })
        val shadow = assertNotNull(evaluated.shadow(RevoktPolicy.DEFAULT.form))
        assertIs<Verdict.Accepted>(shadow)
        assertEquals(emptyList(), engineErrors(shadow), "the enforced exemption's error is not the shadow's")
    }
}
