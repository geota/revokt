// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.ChainSource
import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.PathStatus
import dev.revokt.PreparedGeneration
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.engine.evaluate.EvaluationInput
import dev.revokt.engine.evaluate.evaluate
import dev.revokt.engine.generation.CrliteHandle
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.preload.PreloadIndex
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import dev.revokt.upki.UpkiFixtures.generation
import dev.revokt.verify.JcaSignatureVerifier
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Spec §7.4 "The `NOT_ENROLLED` split", its upki leg (test-plan.md `EnrolmentSplitTest`, §9.3): the upki engine never
 * answers `NOT_ENROLLED` (§3.2's class collapse), so with a preload set held neither `NOT_ENROLLED` nor
 * `ISSUER_UNKNOWN_TO_MOZILLA` fires on it: the key's answer is `NOT_COVERED`. The same evaluation over an engine that
 * answers `NOT_ENROLLED` fires `ISSUER_UNKNOWN_TO_MOZILLA`, so the set is held.
 */
class UpkiEnrolmentSplitTest {
    @TempDir lateinit var work: Path

    private val shims = mutableListOf<StubShim>()

    @AfterEach
    fun noShimMisuse() = shims.forEach { it.assertNoViolations() }

    private val now = 1_000L

    /** An intermediates generation whose preload set holds no certificate: every key is outside the preload keys. */
    private val held: PreloadIndex =
        PreloadSet.build("1800000000000", emptyList(), 1L shl 20).let { set ->
            PreloadIndex.of(
                DatasetGeneration(
                    set.generationId,
                    Freshness.LAST_VERIFIED_POLL,
                    false,
                    now,
                    null,
                    false,
                    true,
                    signedTimestampMillis = 1_800_000_000_000,
                    preload = set,
                ),
            )
        }

    private fun snapshot(prepared: PreparedGeneration): GenerationSnapshot =
        GenerationSnapshot(
            1,
            mapOf(
                Dataset.CRLITE to
                    DatasetGeneration(
                        prepared.generationId,
                        Freshness.RECORD_LAST_MODIFIED,
                        false,
                        now,
                        null,
                        false,
                        true,
                        crlite = CrliteHandle.of(prepared),
                    ),
            ),
        )

    /** A found path whose one leaf-issuer key is the query fixture's. */
    private val decision: PathDecision =
        PathDecision(
            path =
                Finding.Path
                    .Builder()
                    .status(PathStatus.FOUND)
                    .source(ChainSource.RECONSTRUCTED)
                    .issuerSpkiSha256s(listOf(ByteArray(32) { 7 }))
                    .build(),
            detail = PathDetail(),
            issuerKeys = listOf(okio.ByteString.of(*ByteArray(32) { 7 })),
            serial = byteArrayOf(1, 2, 3),
            scts = emptyList(),
            findings = emptyList(),
            parses = listOf(null),
        )

    private fun rules(
        prepared: PreparedGeneration,
        policy: RevoktPolicy,
    ): Set<Rule> =
        evaluate(
            EvaluationInput(listOf(ByteArray(1)), null, snapshot(prepared), policy.form, preload = held),
            "engine",
            { now },
            { decision },
            JcaSignatureVerifier(),
        ).verdict.firedRules

    @Test
    fun `on the upki engine neither rule fires with a preload set held, the key's answer being NOT_COVERED`() {
        // UPKI_REVOCATION_NOT_COVERED, upki's answer for an issuer CRLite does not enroll.
        val shim = StubShim().also { shims += it }.apply { answer = { 1 } }
        UpkiRevocationEngine(shim, work, 1_000).use { engine ->
            val prepared = engine.prepare(generation())
            for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
                assertEquals(setOf(Rule.NOT_COVERED), rules(prepared, policy), "$policy")
            }
            assertEquals(2, shim.checks.size)
        }
        assertEquals(setOf(Rule.ISSUER_UNKNOWN_TO_MOZILLA), rules(NotEnrolled, RevoktPolicy.DEFAULT))
    }

    /** A generation answering `NOT_ENROLLED` for every key: the control. */
    private object NotEnrolled : PreparedGeneration {
        override val generationId: String = "g"

        override val coverageEndMillis: Long? = null

        override fun query(q: CrliteQuery): CrliteQueryResult = CrliteQueryResult.NOT_ENROLLED

        override fun close() = Unit
    }
}
