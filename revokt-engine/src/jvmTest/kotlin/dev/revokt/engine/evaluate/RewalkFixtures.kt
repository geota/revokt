// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class, dev.revokt.RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.KeyabilityClause
import dev.revokt.NoIssuerReason
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.K6_VALIDITY
import dev.revokt.engine.walker.LruMap
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.PresentedReads
import dev.revokt.engine.walker.Rewalk
import dev.revokt.engine.walker.RewalkEnd
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.fixture
import dev.revokt.engine.walker.keyHash
import dev.revokt.engine.walker.lruMap
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureWorld
import dev.revokt.testing.Honest
import dev.revokt.testing.SymVerifier
import dev.revokt.testing.WalkerRowsAs
import okio.ByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/*
 * Fixtures shared by [RewalkTest] and [RewalkRobustnessTest].
 */

/** A fake dataset that hits each of [listed], by DER hash, with record id "rec". */
internal fun listing(vararg listed: FixtureCert): PathEvidence {
    val hashes = listed.map { it.bytesHash }.toSet()
    return PathEvidence { path, i ->
        if (requireNotNull(path[i]).bytesHash in
            hashes
        ) {
            listOf("rec")
        } else {
            emptyList()
        }
    }
}

/** A snapshot with a CRLite generation and one generation per L1/L2 dataset given. */
internal fun layers(vararg evidence: Pair<Dataset, PathEvidence>): GenerationSnapshot =
    GenerationSnapshot(
        EPOCH,
        mapOf(Dataset.CRLITE to generation()) +
            evidence.map { (dataset, e) -> dataset to generation().copy(pathEvidence = e) },
        StubEngine.COVERAGE_END,
    )

internal fun onecrl(vararg listed: FixtureCert) = layers(Dataset.ONECRL to listing(*listed))

internal fun hits(v: Verdict): List<Finding.PathHit> = v.findings.filterIsInstance<Finding.PathHit>()

internal fun hit(
    rule: Rule,
    c: FixtureCert,
    onReportedPath: Boolean,
): Finding.PathHit =
    Finding.PathHit
        .Builder()
        .rule(rule)
        .dataset(Dataset.valueOf(rule.name))
        .certSha256(c.bytesHash.toByteArray())
        .onReportedPath(onReportedPath)
        .recordId(if (rule == Rule.ONECRL) "rec" else null)
        .build()

internal fun hashes(vararg certs: FixtureCert): List<ByteString> = certs.map { it.bytesHash }

internal fun keys(v: Verdict): List<ByteString> = v.path.issuerSpkiSha256s.map { ByteString.of(*it) }

internal fun Evaluated.detail(): PathDetail = requireNotNull(decision) { "no decision" }.detail

/** [h]'s leaf, whose issuer has a second certificate, under the same key, issued by anchor B. */
internal class CrossSigned(
    val h: Honest = Honest(),
) {
    val b: FixtureCert = h.w.root("B", "Root B")
    val iB: FixtureCert =
        h.w.cert("I_B", h.intermediate.subject, b.subject, key = h.intermediate.key, signer = b.key)

    fun fixture(
        vararg extra: FixtureCert,
        presented: List<FixtureCert> = listOf(h.leaf, h.intermediate) + extra + iB,
    ): WalkerFixture = h.w.fixture("pl2", "", presented, listOf(h.root, b), ExpectedWalk.found(h.path))
}

/** [f] decided by the walker-only harness, with no `MAX_PRESENTED` cut and the fallback disabled. */
internal fun harness(
    f: WalkerFixture,
    policy: RevoktPolicy = RevoktPolicy.DEFAULT,
    snapshot: GenerationSnapshot,
    engine: StubEngine = StubEngine.always(CrliteQueryResult.NOT_REVOKED),
): Run = Run(f.presented, policy, snapshot, engine) { WalkerHarness.decide(f, null) }
