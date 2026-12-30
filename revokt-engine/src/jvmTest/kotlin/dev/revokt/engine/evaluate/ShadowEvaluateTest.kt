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
import dev.revokt.engine.ct.SctFixtures
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.fixture
import dev.revokt.testing.Honest
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * The shadow policy's re-run of decision steps 7 and 8 (`Evaluated.shadow`; spec §4 `shadowPolicy`, §5.1 flow step 3a,
 * §5.5): over the enforced evaluation's path, CRLite answers, generation snapshot and clock read, under the shadow's
 * own data rules, outcomes and exemptions and its own boundary; skipped when the enforced boundary caught a throw. The
 * handshake wiring (a shadow with a condition is `ShadowConditionTest`; counters, events) is `ShadowHandshakeTest`, and
 * the `Revokt` setter `ShadowPolicyTest`.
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
        val evaluated = run.evaluate(keepAnswers = true)
        assertIs<Verdict.Accepted>(evaluated.verdict)
        val queries = engine.queries.size
        val shadow = assertNotNull(evaluated.shadow(RevoktPolicy.STRICT.form))
        assertEquals(Rule.NO_SCTS, assertIs<Verdict.Rejected>(shadow).rejectingRule)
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
        val stale = Run.of(honest, RevoktPolicy.DEFAULT, snapshot(generation(31 * DAY))).evaluate(keepAnswers = true)
        assertIs<Verdict.Accepted>(stale.verdict)
        assertEquals(
            emptySet(),
            stale.verdict.dataStates
                .getValue(Dataset.CRLITE)
                .firedRules,
        )
        val strict = assertNotNull(stale.shadow(RevoktPolicy.STRICT.form))
        assertEquals(Rule.STALE, assertIs<Verdict.Rejected>(strict).rejectingRule)
        assertEquals(setOf(Rule.STALE), strict.dataStates.getValue(Dataset.CRLITE).firedRules)
        // No CRLite generation: an enforced policy requiring nothing accepts, a shadow requiring CRLITE fires NO_DATA.
        val nothingRequired =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .build()
        val none = Run.of(honest, nothingRequired, snapshot(null)).evaluate(keepAnswers = true)
        assertIs<Verdict.Accepted>(none.verdict)
        assertEquals(emptyMap(), none.verdict.dataStates)
        val required = assertNotNull(none.shadow(RevoktPolicy.DEFAULT.form))
        assertEquals(Rule.NO_DATA, assertIs<Verdict.Rejected>(required).rejectingRule)
        assertEquals(setOf(Rule.NO_DATA), required.dataStates.getValue(Dataset.CRLITE).firedRules)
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
        val evaluated = run.evaluate(keepAnswers = true)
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
            Run
                .of(
                    honest,
                    RevoktPolicy.DEFAULT,
                    engine = StubEngine.always(CrliteQueryResult.NO_SCTS),
                ).evaluate(keepAnswers = true)
        val shadow =
            assertNotNull(
                evaluated.shadow(strictExempting(Rule.NO_SCTS) { error("consumer exemption") }.form),
            )
        assertIs<Verdict.Rejected>(shadow)
        assertEquals(setOf(Rule.NO_SCTS, Rule.ENGINE_ERROR), shadow.firedRules)
        assertTrue(shadow.findings.none { it is Finding.Exempted }, "not exempt")
        assertEquals(listOf(EngineErrorProducer.EXEMPTION), engineErrors(shadow).map { it.producer })
        assertIs<Verdict.Accepted>(evaluated.verdict)
        assertEquals(emptyList(), engineErrors(evaluated.verdict), "the enforced verdict is unchanged")
        assertEquals(setOf(Rule.NO_SCTS), evaluated.verdict.firedRules)
    }

    @Test
    fun `a throw inside the shadow's boundary is the shadow's EngineError(BOUNDARY), the enforced verdict untouched`() {
        var chains = 0
        val evaluated =
            evaluate(
                EvaluationInput(
                    honest.presented,
                    null,
                    snapshot().servedBy(StubEngine.always(CrliteQueryResult.NO_SCTS)),
                    RevoktPolicy.DEFAULT.form,
                ),
                "StubEngine",
                { NOW },
                { now -> Run.decideFixture(honest, null, now) },
                SctFixtures.Scripted(),
                chainOf = { _, _ ->
                    chains++
                    error("chain build")
                },
                keepAnswers = true,
            )
        assertEquals(0, chains, "DEFAULT runs no exemption, so the enforced evaluation built no chain")
        val shadow = assertNotNull(evaluated.shadow(strictExempting(Rule.NO_SCTS) { true }.form))
        assertEquals(1, chains)
        assertEquals(setOf(Rule.NO_SCTS, Rule.ENGINE_ERROR), shadow.firedRules)
        assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(shadow).map { it.producer })
        assertTrue(shadow.findings.none { it is Finding.Exempted })
        assertIs<Verdict.Accepted>(evaluated.verdict)
        assertEquals(emptyList(), engineErrors(evaluated.verdict))
    }

    @Test
    fun `the shadow is skipped, null, when the enforced verdict carries EngineError(BOUNDARY)`() {
        val walkThrows =
            Run(honest.presented, RevoktPolicy.DEFAULT) { error("walker") }.evaluate(keepAnswers = true)
        val clockThrows =
            Run(honest.presented, RevoktPolicy.DEFAULT, clock = { error("clock") }) { now ->
                Run.decideFixture(honest, null, now)
            }.evaluate(keepAnswers = true)
        val engineThrows =
            Run.of(honest, RevoktPolicy.DEFAULT, engine = StubEngine { error("engine") }).evaluate(keepAnswers = true)
        val exemptionBoundary =
            evaluate(
                EvaluationInput(
                    honest.presented,
                    null,
                    snapshot().servedBy(StubEngine.always(CrliteQueryResult.NO_SCTS)),
                    strictExempting(Rule.NO_SCTS) { true }.form,
                ),
                "StubEngine",
                { NOW },
                { now -> Run.decideFixture(honest, null, now) },
                SctFixtures.Scripted(),
                chainOf = { _, _ -> error("chain build") },
                keepAnswers = true,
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
            Run.of(honest, throwing, engine = StubEngine.always(CrliteQueryResult.NO_SCTS)).evaluate(keepAnswers = true)
        assertEquals(listOf(EngineErrorProducer.EXEMPTION), engineErrors(evaluated.verdict).map { it.producer })
        val shadow = assertNotNull(evaluated.shadow(RevoktPolicy.DEFAULT.form))
        assertIs<Verdict.Accepted>(shadow)
        assertEquals(emptyList(), engineErrors(shadow), "the enforced exemption's error is not the shadow's")
    }

    /** A time source whose first [calls] marks are the monotonic clock's and whose next one throws [t]. */
    private class FailingAfter(
        private val calls: Int,
        private val t: Throwable,
    ) : TimeSource {
        private var marks = 0

        override fun markNow(): TimeMark {
            if (marks++ >= calls) throw t
            return TimeSource.Monotonic.markNow()
        }
    }

    @Test
    fun `an evaluation keeps no answers unless asked, so its shadow is null`() {
        val evaluated = Run.of(honest, engine = StubEngine.always(CrliteQueryResult.NO_SCTS)).evaluate()
        assertNull(evaluated.shadow(RevoktPolicy.STRICT.form))
    }

    @Test
    fun `a throw in the shadow outside step 8's catch is an ENGINE_ERROR shadow with EngineError(BOUNDARY)`() {
        for (policy in listOf(RevoktPolicy.STRICT, RevoktPolicy.DEFAULT)) {
            // §5.5: a StackOverflowError is not fatal; the shadow's first act, its time mark, throws it.
            val evaluated =
                evaluate(
                    EvaluationInput(
                        honest.presented,
                        null,
                        snapshot().servedBy(StubEngine.always(CrliteQueryResult.REVOKED)),
                        RevoktPolicy.DEFAULT.form,
                    ),
                    "StubEngine",
                    { NOW },
                    { now -> Run.decideFixture(honest, null, now) },
                    SctFixtures.Scripted(),
                    timeSource = FailingAfter(1, StackOverflowError("deep")),
                    keepAnswers = true,
                )
            assertEquals(
                Rule.REVOKED,
                assertIs<Verdict.Rejected>(evaluated.verdict).rejectingRule,
                "the enforced verdict",
            )
            assertEquals(emptyList(), engineErrors(evaluated.verdict))
            val shadow = assertNotNull(evaluated.shadow(policy.form))
            assertEquals(setOf(Rule.ENGINE_ERROR), shadow.firedRules)
            val epoch =
                if (policy == RevoktPolicy.STRICT) {
                    assertEquals(Rule.ENGINE_ERROR, assertIs<Verdict.Rejected>(shadow).rejectingRule)
                    shadow.generationEpoch
                } else {
                    assertIs<Verdict.Accepted>(shadow, "DEFAULT allows ENGINE_ERROR").generationEpoch
                }
            assertEquals(EPOCH, epoch)
            val error = engineErrors(shadow).single()
            assertEquals(EngineErrorProducer.BOUNDARY, error.producer)
            assertTrue(error.message.contains("deep"), error.message)
            assertEquals(evaluated.verdict.path, shadow.path)
            assertEquals(evaluated.verdict.crlite, shadow.crlite)
            assertEquals(emptyMap(), shadow.dataStates)
        }
    }

    @Test
    fun `a throw outside step 8's catch leaves a shadow with a condition DISTRUST_CONDITION_UNCHECKED too`() {
        val enforced = RevoktPolicy.DEFAULT.form
        val answers = StubEngine.always(CrliteQueryResult.REVOKED)
        val evaluated =
            evaluate(
                EvaluationInput(honest.presented, null, snapshot().servedBy(answers), enforced),
                "StubEngine",
                { NOW },
                { now -> Run.decideFixture(honest, null, now) },
                SctFixtures.Scripted(),
                timeSource = FailingAfter(1, StackOverflowError("deep")),
                keepAnswers = true,
            )
        val shadow = evaluated.shadow(RevoktPolicy.DEFAULT.distrusting(Conditions.P256_ISSUERS).form)
        assertEquals(
            Rule.DISTRUST_CONDITION_UNCHECKED,
            assertIs<Verdict.Rejected>(shadow).rejectingRule,
            "DEFAULT allows ENGINE_ERROR",
        )
        assertEquals(setOf(Rule.ENGINE_ERROR, Rule.DISTRUST_CONDITION_UNCHECKED), shadow.firedRules)
        assertEquals(evaluated.verdict.path, shadow.path)
        assertNull(shadow.crlite, "the enforced answers are for the enforced path")
    }

    @Test
    fun `a fatal error in the shadow propagates`() {
        val evaluated =
            evaluate(
                EvaluationInput(
                    honest.presented,
                    null,
                    snapshot().servedBy(StubEngine.always(CrliteQueryResult.NOT_REVOKED)),
                    RevoktPolicy.DEFAULT.form,
                ),
                "StubEngine",
                { NOW },
                { now -> Run.decideFixture(honest, null, now) },
                SctFixtures.Scripted(),
                timeSource = FailingAfter(1, OutOfMemoryError("fatal")),
                keepAnswers = true,
            )
        assertFailsWith<OutOfMemoryError> { evaluated.shadow(RevoktPolicy.STRICT.form) }
    }
}
