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
import dev.revokt.PathStatus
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

    /** How often the last [run]'s verifier was asked about the signature on [own], in every policy together. */
    private var asked = 0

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
            if (message.contentEquals(own.tbs)) asked++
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
        anchors: List<FixtureCert> = listOf(a),
    ): Evaluated {
        asked = 0
        val f = cw.fixture(presented, anchors)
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
                Triple("the condition", conditioned, layers()) to setOf(Rule.DISTRUST_CONDITION_UNCHECKED),
                Triple("the dates", RevoktPolicy.DEFAULT, dates) to setOf(Rule.DISTRUST_AFTER_UNCHECKED),
                Triple("an exemption", exempting, layers()) to emptySet(),
                Triple("all of them", exempting.distrusting(Conditions.P256_ISSUERS), dates) to
                    setOf(Rule.DISTRUST_CONDITION_UNCHECKED, Rule.DISTRUST_AFTER_UNCHECKED),
            )
        for ((asks, unchecked) in asking) {
            val (who, policy, snapshot) = asks
            val working = run(null, policy, snapshot).verdict
            assertEquals(1, asked, who)
            assertEquals(emptySet(), working.firedRules - Rule.NO_SCTS, who)
            assertEquals(emptyList(), errors(working), who)
            val lifted = working.findings.filterIsInstance<Finding.Exempted>().map { it.rule }
            assertEquals(listOf(Rule.NO_SCTS).filter { "exemption" in who || "all" in who }, lifted, who)
            val v = run(own, policy, snapshot).verdict
            assertEquals(unchecked, v.firedRules - Rule.NO_SCTS, who)
            assertEquals(emptyList(), v.findings.filterIsInstance<Finding.Exempted>(), who)
            assertEquals(listOf(error), errors(v), who)
            assertEquals(1, asked, who)
        }
        assertEquals(emptyList(), errors(run(own, RevoktPolicy.DEFAULT).verdict), "nobody asked")
        assertEquals(0, asked, "nobody asked")
    }

    @Test
    fun `the two policies share one answer, whichever asked`() {
        // Only the enforced policy asks: a shadow with no condition has the finding all the same.
        val alone = run(own, conditioned)
        assertEquals(listOf(error), errors(alone.verdict))
        assertEquals(listOf(error), errors(assertNotNull(alone.shadow(RevoktPolicy.DEFAULT.form))))
        assertEquals(1, asked)
        for ((snapshot, enforced) in listOf(layers() to emptyList(), dates to listOf(error))) {
            val e = run(own, RevoktPolicy.DEFAULT, snapshot)
            assertEquals(enforced, errors(e.verdict))
            assertEquals(enforced.size, asked)
            assertEquals(listOf(error), errors(assertNotNull(e.shadow(conditioned.form))))
            assertEquals(1, asked)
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
        assertEquals(setOf(Rule.DISTRUST_AFTER_UNCHECKED), aside.verdict.firedRules - Rule.NO_SCTS)
        assertEquals(listOf(error), errors(aside.verdict))
        // After that the reported path, out of date, gives way to none: a dated root hides above another loose certificate.
        val b = cw.root("B")
        val hidden = cw.w.withOuterAlgorithm(beside, DistrustPlatformTest.LOOSE)
        val old = cw.expired { cw.cross(under, b) }
        val none =
            run(
                own,
                RevoktPolicy.DEFAULT,
                dated,
                listOf(end, loose, own),
                listOf(end, hidden, old),
                anchors = listOf(a, b),
            )
        assertEquals(PathStatus.NOT_DER, none.verdict.path.status)
        assertEquals(listOf(error), errors(none.verdict))
        assertEquals(1, asked)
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
