// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.policy

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Layer
import dev.revokt.Outcome
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktCounters
import dev.revokt.Rule
import dev.revokt.RuleClass
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The [0.1] items of spec §9 "`Rule` model tests", except two held elsewhere: the `BasicReason` map and the model's
 * equality with the golden fixture are jvmTest's (`RuleGoldenTest`), and "the golden growability fixture diff is
 * additive" is the build's `verifyRuleGrowability` check (#73).
 */
class RuleModelTest {
    private val day = 24L * 60 * 60 * 1_000

    @Test
    fun `declaration order is precedence, grouped by class`() {
        assertEquals(Rule.entries.sortedBy { it.ruleClass }, Rule.entries)
        assertEquals(Rule.entries, Rule.PRECEDENCE)
    }

    @Test
    fun `both preset tables are total over Rule entries and Dataset entries`() {
        for (preset in Preset.entries) {
            val table = PolicyTable.preset(preset)
            assertEquals(Rule.entries.size, Rule.entries.map(table::outcome).size, "$preset outcomes")
        }
    }

    @Test
    fun `the DEFAULT preset is the spec 8 table`() {
        val rejected =
            setOf(
                Rule.REVOKED,
                Rule.DENYLIST,
                Rule.ONECRL,
                Rule.CRLSET,
                Rule.DISTRUST_CONDITION,
                Rule.DISTRUST_AFTER,
                Rule.PATH_BUDGET_EXCEEDED,
                Rule.NO_DATA,
                Rule.NOT_DER,
                Rule.DISTRUST_CONDITION_UNCHECKED,
            )
        for (rule in Rule.entries) {
            val expected = if (rule in rejected) Outcome.REJECT else Outcome.ALLOW
            assertEquals(expected, PolicyTable.DEFAULT.outcome(rule), "$rule")
        }
        assertEquals(mapOf(Dataset.CRLITE to StalenessTable(3 * day, null)), PolicyTable.DEFAULT.staleness)
    }

    @Test
    fun `the STRICT preset is the spec 8 table`() {
        for (rule in Rule.entries) {
            val expected = if (rule == Rule.NOT_COVERED) Outcome.ALLOW else Outcome.REJECT
            assertEquals(expected, PolicyTable.STRICT.outcome(rule), "$rule")
        }
        assertEquals(mapOf(Dataset.CRLITE to StalenessTable(3 * day, 30 * day)), PolicyTable.STRICT.staleness)
    }

    @Test
    fun `each rule new at 0_4 is the last of its class group when it was added, with its tuple`() {
        val tuples =
            mapOf(
                Rule.DENYLIST to Triple(RuleClass.EVIDENCE, Layer.DENYLIST, false),
                Rule.ONECRL to Triple(RuleClass.EVIDENCE, Layer.ONECRL, true),
                Rule.CRLSET to Triple(RuleClass.EVIDENCE, Layer.CRLSET, false),
                Rule.DISTRUST_CONDITION to Triple(RuleClass.EVIDENCE, null, true),
                Rule.DISTRUST_CONDITION_UNCHECKED to Triple(RuleClass.UNEVALUABLE, null, false),
                Rule.DISTRUST_AFTER to Triple(RuleClass.EVIDENCE, Layer.DISTRUST_AFTER, true),
                Rule.DISTRUST_AFTER_UNCHECKED to Triple(RuleClass.UNEVALUABLE, Layer.DISTRUST_AFTER, true),
                Rule.ISSUER_UNKNOWN_TO_MOZILLA to Triple(RuleClass.NON_ANSWER, Layer.CRLITE, true),
                Rule.MTC_UNCHECKED to Triple(RuleClass.NON_ANSWER, null, true),
                Rule.CT_NOT_MET to Triple(RuleClass.EVIDENCE, Layer.CT, true),
                Rule.CT_UNVERIFIED to Triple(RuleClass.NON_ANSWER, Layer.CT, true),
                Rule.CT_LIST_UNUSABLE to Triple(RuleClass.NON_ANSWER, Layer.CT, true),
            )
        for ((rule, tuple) in tuples) {
            assertEquals(tuple, Triple(rule.ruleClass, rule.layer, rule.exemptable), "$rule")
            assertEquals("0.4", PolicyTable.introducedIn(rule), "$rule")
            for (preset in Preset.entries) assertNull(PolicyTable.flippedIn(preset, rule), "$preset $rule")
        }
        assertEquals(
            listOf(
                Rule.REVOKED,
                Rule.DENYLIST,
                Rule.ONECRL,
                Rule.CRLSET,
                Rule.DISTRUST_CONDITION,
                Rule.DISTRUST_AFTER,
                Rule.CT_NOT_MET,
                Rule.PATH_BUDGET_EXCEEDED,
            ),
            Rule.PRECEDENCE.take(8),
        )
        assertEquals(
            listOf(Rule.NOT_DER, Rule.DISTRUST_CONDITION_UNCHECKED, Rule.DISTRUST_AFTER_UNCHECKED, Rule.NOT_ENROLLED),
            Rule.PRECEDENCE.dropWhile { it != Rule.NOT_DER }.take(4),
        )
        assertEquals(
            listOf(
                Rule.ISSUER_UNKNOWN_TO_MOZILLA,
                Rule.MTC_UNCHECKED,
                Rule.CT_UNVERIFIED,
                Rule.CT_LIST_UNUSABLE,
                Rule.STALE,
            ),
            Rule.PRECEDENCE.takeLast(5),
        )
        val rejecting =
            listOf(
                Rule.DENYLIST,
                Rule.ONECRL,
                Rule.CRLSET,
                Rule.DISTRUST_CONDITION,
                Rule.DISTRUST_AFTER,
                Rule.DISTRUST_CONDITION_UNCHECKED,
            )
        // They enter at 0.4 rejecting where §8 says, with no ALLOW minor (onecrl.md §5, B131).
        for (rule in rejecting) {
            for (preset in Preset.entries) {
                assertEquals(Outcome.REJECT, PolicyTable.preset(preset).outcome(rule), "$preset $rule")
            }
        }
        val inStrict =
            listOf(
                Rule.DISTRUST_AFTER_UNCHECKED,
                Rule.ISSUER_UNKNOWN_TO_MOZILLA,
                Rule.MTC_UNCHECKED,
                Rule.CT_NOT_MET,
                Rule.CT_UNVERIFIED,
                Rule.CT_LIST_UNUSABLE,
            )
        for (rule in inStrict) {
            assertEquals(Outcome.ALLOW, PolicyTable.DEFAULT.outcome(rule), "$rule")
            assertEquals(Outcome.REJECT, PolicyTable.STRICT.outcome(rule), "$rule")
        }
        assertEquals("0.4", PolicyTable.CURRENT_MINOR)
    }

    @Test
    fun `neither preset requires or ages an M2 dataset`() {
        for (table in listOf(PolicyTable.DEFAULT, PolicyTable.STRICT)) {
            for (dataset in Dataset.entries - Dataset.CRLITE) {
                assertTrue(dataset !in table.requiredDatasets, "$dataset")
                assertTrue(dataset !in table.staleness, "$dataset")
            }
        }
    }

    @Test
    fun `both presets require CRLite and share signedSourceFailingAfter`() {
        for (table in listOf(PolicyTable.DEFAULT, PolicyTable.STRICT)) {
            assertEquals(setOf(Dataset.CRLITE), table.requiredDatasets)
            assertEquals(day, table.signedSourceFailingAfterMillis)
        }
    }

    @Test
    fun `the empty-path rules are exemptable path rules`() {
        assertEquals(setOf(Rule.NO_ISSUER, Rule.DISTRUST_AFTER_UNCHECKED), PolicyTable.EMPTY_PATH)
        assertTrue(PolicyTable.EMPTY_PATH.all { it.exemptable && it.layer in setOf(Layer.PATH, Layer.DISTRUST_AFTER) })
    }

    @Test
    fun `the PathStatus to Rule table`() {
        val expected =
            mapOf(
                PathStatus.FOUND to null,
                PathStatus.NOT_WALKED to null,
                PathStatus.NO_ISSUER to Rule.NO_ISSUER,
                PathStatus.PATH_BUDGET_EXCEEDED to Rule.PATH_BUDGET_EXCEEDED,
                PathStatus.PARSE_FAILED to Rule.PARSE_FAILED,
                PathStatus.NOT_DER to Rule.NOT_DER,
            )
        assertEquals(PathStatus.entries.toSet(), expected.keys)
        for ((status, rule) in expected) assertEquals(rule, status.firedRule(), "$status")
    }

    @Test
    fun `the CrliteQueryResult to Rule table`() {
        val sameNamed =
            listOf(
                CrliteQueryResult.REVOKED,
                CrliteQueryResult.NOT_COVERED,
                CrliteQueryResult.NOT_ENROLLED,
                CrliteQueryResult.NO_SCTS,
            )
        for (published in listOf(false, true)) {
            for (result in sameNamed) assertEquals(Rule.valueOf(result.name), result.firedRule(published), "$result")
            assertNull(CrliteQueryResult.NOT_REVOKED.firedRule(published))
            assertEquals(Rule.ENGINE_ERROR, CrliteQueryResult.ENGINE_ERROR.firedRule(published))
        }
        // Rule.NO_DATA is driven by requiredDatasets: an engine's NO_DATA with a generation published is its error.
        assertNull(CrliteQueryResult.NO_DATA.firedRule(generationPublished = false))
        assertEquals(Rule.ENGINE_ERROR, CrliteQueryResult.NO_DATA.firedRule(generationPublished = true))
    }

    @Test
    fun `the status maps reach every rule but the data rules, the path-level rules and the preload split`() {
        val reached =
            PathStatus.entries.mapNotNull { it.firedRule() }.toSet() +
                CrliteQueryResult.entries.flatMap { r -> listOf(false, true).mapNotNull { r.firedRule(it) } }
        // DENYLIST, ONECRL and CRLSET fire from the L1/L2 path layer (onecrl.md §4); ISSUER_UNKNOWN_TO_MOZILLA from a
        // NOT_ENROLLED answer for a key outside the preload keys (§4, §7.4), which needs a preload set; MTC_UNCHECKED
        // from the kind of the path (§5.1 step 3); DISTRUST_CONDITION and DISTRUST_CONDITION_UNCHECKED from the policy's condition (§4.1); DISTRUST_AFTER and
        // DISTRUST_AFTER_UNCHECKED from the distrust dates (§4.2); the CT rules from the CT layer (§5.7).
        val elsewhere =
            setOf(
                Rule.DENYLIST,
                Rule.ONECRL,
                Rule.CRLSET,
                Rule.DISTRUST_CONDITION,
                Rule.DISTRUST_CONDITION_UNCHECKED,
                Rule.DISTRUST_AFTER,
                Rule.DISTRUST_AFTER_UNCHECKED,
                Rule.ISSUER_UNKNOWN_TO_MOZILLA,
                Rule.MTC_UNCHECKED,
                Rule.CT_NOT_MET,
                Rule.CT_UNVERIFIED,
                Rule.CT_LIST_UNUSABLE,
            )
        assertEquals(Rule.entries.toSet() - setOf(Rule.NO_DATA, Rule.STALE) - elsewhere, reached)
    }

    @Test
    fun `the counters are zero-filled`() {
        val counts = zeroRuleCounts()
        assertEquals(Rule.entries, counts.keys.toList())
        assertTrue(counts.values.all { it == 0L })
        val parseFailed = zeroParseFailedCounts()
        assertEquals(PathReason.entries.filter { it.status == PathStatus.PARSE_FAILED }, parseFailed.keys.toList())
        assertTrue(parseFailed.values.all { it == 0L })
        // RevoktCounters's rule-keyed maps, built empty, are filled over Rule.entries.
        val counters = RevoktCounters.Builder().build()
        for (map in listOf(
            counters.rejects,
            counters.wouldRejects,
            counters.shadowWouldRejects,
            counters.fired,
            counters.exempted,
        )) {
            assertEquals(counts, map)
        }
        assertEquals(parseFailed, counters.parseFailed)
    }
}
