// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.crlset.CrlSetFile
import dev.revokt.engine.crlset.CrlSetGeneration
import dev.revokt.engine.crlset.TestCrlSet
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.ByteChain
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.lruMap
import dev.revokt.testing.CertId
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.Honest
import dev.revokt.testing.KeyId
import dev.revokt.testing.SymOids
import dev.revokt.testing.SymVerifier
import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The chains and helpers of [NoPathLayerTest] and [NoPathAnchorTest]. */
open class NoPathFixtures {
    internal companion object {
        const val SHA1_RSA = "1.2.840.113549.1.1.5"
        const val PSS_OID = "1.2.840.113549.1.1.10"
        val BITS = TestDer.tlv(0x03, TestDer.bytes(0, 1))
    }

    internal val h = Honest()
    internal val codeSigning = TestDer.extension("2.5.29.37", TestDer.seq(TestDer.oid("1.3.6.1.5.5.7.3.3")))

    /** A sub-CA under [h]'s intermediate that may not issue for serverAuth, and a leaf under it: no path is found. */
    internal val refused =
        h.w.cert(
            "X",
            h.w.name("Refused"),
            h.intermediate.subject,
            signer = h.intermediate.key,
            extensions = listOf(codeSigning),
        )
    internal val leaf = h.w.cert("L_X", h.w.name("leaf.example"), refused.subject, h.w.leafKey(), refused.key)

    /** A certificate related to nothing else here. */
    internal val stray = h.w.cert("S", h.w.name("Stray"), h.w.name("Nobody"))

    /** Strict DER that is not a Certificate: a leaf that is `PARSE_FAILED(STRUCTURE)`. */
    internal val unreadable = TestDer.seq(TestDer.tlv(0x05))
    internal val oversize = ByteArray(RevoktLimits.MAX_CERT_BYTES + 1)

    internal val presets = listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)

    internal fun fixture(
        presented: List<ByteArray>,
        anchors: List<FixtureCert> = listOf(h.root),
        links: Set<Pair<CertId, KeyId>> = h.w.ok,
    ): WalkerFixture =
        WalkerFixture(
            "np",
            "",
            presented,
            anchors.map { it.der },
            links,
            ExpectedWalk(ExpectedWalk.Kind.NOT_FOUND),
        )

    internal fun evaluated(
        presented: List<ByteArray>,
        vararg evidence: Pair<Dataset, PathEvidence>,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        host: String? = null,
        anchors: List<FixtureCert> = listOf(h.root),
        links: Set<Pair<CertId, KeyId>> = h.w.ok,
    ): Evaluated = Run.of(fixture(presented, anchors, links), policy, layers(*evidence), host = host).evaluate()

    internal fun ders(vararg certs: FixtureCert): List<ByteArray> = certs.map { it.der }

    internal fun crlSet(file: TestCrlSet): Pair<Dataset, PathEvidence> =
        Dataset.CRLSET to CrlSetGeneration("0".repeat(64), "1", CrlSetFile.parse(file.bytes()))

    internal fun serialOf(c: FixtureCert): ByteArray = WalkerCerts.cert(c.der).serial

    internal fun recordIds(v: Verdict): List<String?> = hits(v).map { it.recordId }

    /** Rejected by [rule] beside [status]'s own rule, with nothing about the path changed. */
    internal fun assertEvidence(
        e: Evaluated,
        rule: Rule,
        status: PathStatus,
        reason: PathReason,
        vararg listed: FixtureCert,
    ) {
        val v = assertIs<Verdict.Rejected>(e.verdict)
        assertEquals(rule, v.rejectingRule)
        assertEquals(setOf(rule, Rule.valueOf(status.name)), v.firedRules)
        assertEquals(status, v.path.status)
        assertEquals(reason, v.path.reason)
        assertNull(v.path.anchorCertSha256)
        assertEquals(emptyList(), v.path.issuerSpkiSha256s)
        assertEquals(emptyList(), e.detail().reportedPathSha256s)
        assertEquals(0, e.detail().pathsFound)
        assertEquals(listed.map { it.bytesHash }, hits(v).map { it.certSha256.toByteString() })
        assertTrue(hits(v).none { it.onReportedPath }, "there is no reported path")
    }

    /** This world's verifier, but [answer] for [certs], counting its calls. */
    internal inner class Undecided(
        certs: Set<FixtureCert>,
        private val answer: () -> VerifyResult,
    ) : SignatureVerifier {
        private val messages = certs.map { it.tbs.toByteString() }
        private val world = SymVerifier(h.w.ok, emptySet())
        var calls = 0

        override fun verify(
            sigAlg: ByteArray,
            spki: ByteArray,
            message: ByteArray,
            signature: ByteArray,
        ): VerifyResult {
            calls++
            return if (message.toByteString() in messages) answer() else world.verify(sigAlg, spki, message, signature)
        }

        override fun unsupportedOids(): Set<String> = emptySet()
    }

    /** A sub-CA of [issuer], or named as if of it, that may not issue for serverAuth. */
    internal fun refusedUnder(
        issuer: FixtureCert,
        sigOid: String = SymOids.SIGNATURE,
        extensions: List<ByteArray> = listOf(codeSigning),
    ): FixtureCert =
        h.w.cert(
            "Y",
            h.w.name("Refused under ${issuer.label}"),
            issuer.subject,
            signer = issuer.key,
            sigOid = sigOid,
            extensions = extensions,
        )

    internal fun below(issuer: FixtureCert): FixtureCert =
        h.w.cert("L_Y", h.w.name("leaf.example"), issuer.subject, h.w.leafKey(), issuer.key)

    /** decide over [f]'s anchors, on a trust-manager path with no fallback, for [chain], with [stepFour]'s platform. */
    internal fun decideOver(
        f: WalkerFixture,
        chain: PresentedCertificates = ByteChain(f.presented),
        stepFour: StepFour? = null,
        verifier: SignatureVerifier = SymVerifier(f.ok, f.unsupported),
    ): (Long) -> PathDecision =
        { now ->
            val memo = lruMap<Pair<ByteString, ByteString>, VerifyResult>(RevoktLimits.CROSS_CALL_MEMO_ENTRIES)
            val context =
                DecideContext(
                    verifier,
                    verifier.unsupportedOids(),
                    memo,
                    null,
                    now,
                    platformOnly = true,
                    stepFour = stepFour,
                )
            decide(chain, f.index(), WalkerHarness.snapshot(f.snapshot), context)
        }
}
