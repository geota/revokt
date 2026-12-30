// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.Rule
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Timeout
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §7.4 "The dataset", data-path fixture (j)'s seed-only start: a fetching source configures `INTERMEDIATES` beside
 * `CRLITE`, and no seed carries it, so a start served by the seed alone (its first sync failing) has no intermediates
 * generation, leaves `pending` at the start task's end, and under both presets never fires `NO_DATA` for it: the
 * presets neither require it nor age it. Its record cap is `limits { maxPreloadRecords }` (Java `maxPreloadRecords(…)`).
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class PreloadStartTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun close() {
        opened.forEach { it.close() }
    }

    private fun Revokt.awaitState(predicate: (RevoktState) -> Boolean): RevoktState =
        runBlocking { withTimeout(30_000) { state.first(predicate) } }

    @Test
    fun `fixture (j) a seed-only start has no intermediates generation, is not pending, and fires no NO_DATA for it`() {
        for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            val revokt =
                TestSeed
                    .soleSeed(ScriptedSeed({ TestSeed.bytes }), CountingEngine())
                    .enforcement(Enforcement.OBSERVE)
                    .policy(policy)
                    .build()
                    .also { opened += it }
            revokt.start()
            val state = revokt.awaitState { s -> s.dataStates.values.none { it.pending } }
            val preload = assertNotNull(state.dataStates[Dataset.INTERMEDIATES], "${state.dataStates}")
            assertNull(preload.generationId)
            assertFalse(preload.pending)
            assertNotNull(state.dataStates[Dataset.CRLITE]?.generationId, "the seed is live")
            val verdict =
                revokt.evaluator.evaluate(EvaluationRequest.Builder().presented(listOf(ByteArray(1))).build())
            val data = assertNotNull(verdict.dataStates[Dataset.INTERMEDIATES], "${verdict.dataStates}")
            assertNull(data.generationId)
            assertTrue(Rule.NO_DATA !in data.firedRules, "$policy: ${data.firedRules}")
            assertEquals(false, policy.requiredDatasets.contains(Dataset.INTERMEDIATES))
        }
    }

    @Test
    fun `maxPreloadRecords is set alike by the DSL and the Java builder, a later call replacing an earlier one`() {
        val dsl = bare().limits { maxPreloadRecords = 16_384 }.build().also { opened += it }
        val java =
            bare()
                .maxPreloadRecords(9_000)
                .maxPreloadRecords(16_384)
                .build()
                .also { opened += it }
        assertEquals(listOf(16_384, 16_384), listOf(dsl.config.maxPreloadRecords, java.config.maxPreloadRecords))
    }
}
