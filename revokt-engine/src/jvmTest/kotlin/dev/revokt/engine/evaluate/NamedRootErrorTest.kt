// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.ExemptionTables.compiled
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.bytesHash
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.SymOids
import dev.revokt.testing.SymVerifier
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * Spec §4.2 "A full test": a verifier that throws while revokt works out whether a named path ends at its root is one
 * `Finding.VerifierError`, only where something asked, and the root is not known.
 */
@Timeout(120)
class NamedRootErrorTest : NoPathFixtures() {
    private val cw = ConditionWorld()
    private val a = cw.root("A")
    private val own = cw.root("This host's own")
    private val under = cw.ca("J", own)
    private val end = cw.leaf(under)
    private val dates = layers().distrusting(cw.root("C"))
    private val conditioned = RevoktPolicy.DEFAULT.distrusting(Conditions.P256_ISSUERS)
    private val exempting =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .rule(Rule.NO_SCTS, Outcome.REJECT)
            .exempt(Rule.NO_SCTS, own.bytesHash.hex().let { hash -> compiled(roots = listOf(hash)) { root == hash } })
            .build()

    /** The world's verifier, which throws for the signature on [failing]. */
    private fun throwing(
        failing: FixtureCert?,
        verifier: SignatureVerifier,
    ) = object : SignatureVerifier by verifier {
        override fun verify(
            sigAlg: ByteArray,
            spki: ByteArray,
            message: ByteArray,
            signature: ByteArray,
        ): VerifyResult {
            check(failing == null || !message.contentEquals(failing.tbs)) { "a provider's failure" }
            return verifier.verify(sigAlg, spki, message, signature)
        }
    }

    private fun run(
        failing: FixtureCert?,
        policy: RevoktPolicy,
        snapshot: GenerationSnapshot = layers(),
        path: List<FixtureCert> = listOf(end, under, own),
        presented: List<FixtureCert> = listOf(end, under),
        accepts: Boolean = false,
    ): Evaluated {
        val f = cw.fixture(presented, listOf(a))
        val paths =
            PlatformPaths { _, other ->
                if (other == null) path.map { it.der } else other.takeIf { accepts } ?: throw CertificateException("no")
            }
        val engine = StubEngine.always(CrliteQueryResult.NO_SCTS)
        val verifier = throwing(failing, SymVerifier(f.ok, f.unsupported))
        return Run(f.presented, policy, snapshot, engine, "h.test") {
            decideOver(f, stepFour = StepFour("h.test", paths), verifier = verifier)(it)
        }.evaluate(keepAnswers = true)
    }

    private fun errors(v: Verdict) = v.findings.filterIsInstance<Finding.VerifierError>()

    private val error = Finding.VerifierError.of(SymOids.SIGNATURE, "a provider's failure")

    @Test
    fun `the condition, the dates and an exemption each report the throw, once, and nobody else does`() {
        val asking =
            listOf(
                Triple("the condition", conditioned, layers()) to setOf(Rule.POLICY_UNCHECKED),
                Triple("the dates", RevoktPolicy.DEFAULT, dates) to setOf(Rule.DISTRUST_UNCHECKED),
                Triple("an exemption", exempting, layers()) to emptySet(),
                Triple("all of them", exempting.distrusting(Conditions.P256_ISSUERS), dates) to
                    setOf(Rule.POLICY_UNCHECKED, Rule.DISTRUST_UNCHECKED),
            )
        for (failing in listOf(own, under, end)) {
            for ((asks, unchecked) in asking) {
                val (who, policy, snapshot) = asks
                val at = "$who, ${failing.label}"
                assertEquals(emptySet(), run(null, policy, snapshot).verdict.rules - Rule.NO_SCTS, at)
                assertEquals(emptyList(), errors(run(null, policy, snapshot).verdict), at)
                val v = run(failing, policy, snapshot).verdict
                assertEquals(unchecked, v.rules - Rule.NO_SCTS, at)
                assertEquals(emptyList(), v.findings.filterIsInstance<Finding.Exempted>(), at)
                assertEquals(listOf(error), errors(v), at)
            }
            assertEquals(emptyList(), errors(run(failing, RevoktPolicy.DEFAULT).verdict), "nobody asked")
        }
    }

    @Test
    fun `the shadow reports it once too, also when it alone asked`() {
        for ((snapshot, enforced) in listOf(layers() to emptyList(), dates to listOf(error))) {
            val e = run(own, RevoktPolicy.DEFAULT, snapshot)
            assertEquals(enforced, errors(e.verdict))
            assertEquals(listOf(error), errors(assertNotNull(e.shadow(conditioned.form))))
            assertEquals(enforced, errors(e.verdict))
        }
    }

    @Test
    fun `it stays when another path is reported or the platform's was set aside`() {
        // The walk's path to A is reported in place of the platform's own, which only looks as if it had a root.
        val i = cw.ca("I", a)
        val other = cw.leaf(i)
        val stranger = cw.root("Stranger")
        val dated = layers().distrusting(a)
        val moved =
            run(stranger, RevoktPolicy.DEFAULT, dated, listOf(other, i, stranger), listOf(other, i), accepts = true)
        assertEquals(hashes(other, i, a), moved.detail().reportedPathSha256s)
        assertEquals(listOf(error), errors(moved.verdict))
        // The set-aside path is asked about beside the path the platform refused.
        val loose = cw.w.withOuterAlgorithm(under, DistrustPlatformTest.LOOSE)
        val beside = cw.cross(under, a)
        val aside = run(own, RevoktPolicy.DEFAULT, dates, listOf(end, loose, own), listOf(end, beside))
        assertEquals(setOf(Rule.DISTRUST_UNCHECKED), aside.verdict.rules - Rule.NO_SCTS)
        assertEquals(listOf(error), errors(aside.verdict))
    }

    @Test
    fun `it is reported for a path the caller verified`() {
        for ((snapshot, expected) in listOf(layers() to emptyList(), dates to listOf(error))) {
            val rig =
                EvaluatorRig(
                    cw.fixture(emptyList(), listOf(a)),
                    generation = snapshot,
                    verifier = { throwing(own, it) },
                )
            val path = listOf(end, under, own).map { it.der }
            val v = rig.evaluate(EvaluationRequest.Builder().verifiedPath(path).build())
            assertEquals(expected, errors(v))
        }
    }
}
