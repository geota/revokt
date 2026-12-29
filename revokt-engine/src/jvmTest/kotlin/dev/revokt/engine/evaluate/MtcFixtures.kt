// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class, dev.revokt.RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.FakeX509Certificate
import dev.revokt.NoIssuerReason
import dev.revokt.RevoktPolicy
import dev.revokt.Verdict
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.runtime.Listeners
import dev.revokt.engine.runtime.PlatformChain
import dev.revokt.engine.runtime.StatusCounters
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureWorld
import java.io.File
import java.util.Base64

/*
 * Fixtures shared by [MtcPathTest], [MtcRevocationTest] and [MtcExemptionTest] (spec §5.1 step 3 "MTC path").
 */

internal const val MTC_PROOF: String = "1.3.6.1.5.5.7.6.67"
internal const val MTC_CA_EXTENSION: String = "1.3.6.1.5.5.7.1.38"

/** The critical extension that makes a CA a Merkle Tree CA; revokt never reads its value. */
internal val MTC_CA: ByteArray = TestDer.extension(MTC_CA_EXTENSION, TestDer.seq(), critical = true)

/** A `Validity` that holds at [NOW], and one that ended before it. */
internal val IN_DATE: ByteArray = validity("250101000000Z", "350101000000Z")
internal val OUT_OF_DATE: ByteArray = validity("250101000000Z", "270101000000Z")

internal fun validity(
    from: String,
    to: String,
): ByteArray = TestDer.seq(TestDer.tlv(0x17, from.encodeToByteArray()), TestDer.tlv(0x17, to.encodeToByteArray()))

/** BoringSSL's Merkle Tree CA and a certificate it issued (`corpus/mtc`, docs/dev/corpus.md). */
internal object BoringMtc {
    val ca: ByteArray by lazy { pem("ca_cert.pem") }
    val leaf: ByteArray by lazy { pem("cert_33_0.pem") }
    val path: List<ByteArray> get() = listOf(leaf, ca)

    private fun pem(name: String): ByteArray {
        val dir = checkNotNull(System.getProperty("revokt.mtcCorpus")) { "revokt.mtcCorpus not set" }
        val text = File(dir, "boringssl-f24cd3cd/$name").readText()
        val body = text.substringAfter("-----BEGIN CERTIFICATE-----").substringBefore("-----END CERTIFICATE-----")
        return Base64.getMimeDecoder().decode(body)
    }
}

/**
 * A Merkle Tree CA and a certificate under it, of one [FixtureWorld]. The leaf's issuer name is a RELATIVE-OID value, as
 * a real one's is, so it is outside the keyability profile; with [keyable] it is an ordinary string. [caValidity] and
 * [leafValidity] are `Validity` TLVs, in date by default.
 */
internal class MtcWorld(
    keyable: Boolean = false,
    leafAlgorithm: String = MTC_PROOF,
    caExtensions: List<ByteArray> = listOf(MTC_CA),
    leafExtensions: List<ByteArray> = emptyList(),
    caValidity: ByteArray = IN_DATE,
    leafValidity: ByteArray = IN_DATE,
) {
    val w: FixtureWorld = FixtureWorld()
    val caName: ByteArray = w.name("mtc", if (keyable) FixtureWorld.UTF8_STRING else RELATIVE_OID)
    val ca: FixtureCert = w.withValidity(caValidity) { w.cert("MTC CA", caName, caName, extensions = caExtensions) }
    val leaf: FixtureCert =
        w.withValidity(leafValidity) {
            w.cert(
                "MTC",
                w.name("leaf.example"),
                caName,
                w.leafKey(),
                sigOid = leafAlgorithm,
                extensions = leafExtensions,
            )
        }
    val path: List<ByteArray> = listOf(leaf.der, ca.der)

    private companion object {
        const val RELATIVE_OID = 0x0d
    }
}

/** An evaluator over [anchors], which this file's tests hand a platform path; its walk verifies nothing. */
internal fun mtcRig(
    anchors: List<ByteArray>,
    policy: RevoktPolicy = RevoktPolicy.DEFAULT,
    generation: GenerationSnapshot = snapshot(),
    engine: StubEngine = StubEngine.always(CrliteQueryResult.NOT_REVOKED),
): EvaluatorRig =
    EvaluatorRig(
        WalkerFixture("mtc", "", emptyList(), anchors, emptySet(), ExpectedWalk.notFound(NoIssuerReason.NO_CANDIDATE)),
        policy,
        generation,
        engine,
    )

/** The two routes a path the platform verified takes into a decision. */
internal enum class PlatformRoute {
    /** Decision step 4: the leaf is presented alone, and the platform returns the path. */
    STEP_FOUR {
        override fun evaluate(
            rig: EvaluatorRig,
            path: List<ByteArray>,
        ): Verdict {
            val counters = StatusCounters()
            val certificates = path.map { der -> FakeX509Certificate({ der }) }
            return rig.handshakes(counters, Listeners(counters)).evaluate(
                arrayOf(certificates[0]),
                "leaf.example",
                rig.indexed!!,
                Enforcement.ENFORCE,
                platform = PlatformChain { _, _ -> certificates },
            )
        }
    },

    /** `EvaluationRequest.verifiedPath`. */
    VERIFIED_PATH {
        override fun evaluate(
            rig: EvaluatorRig,
            path: List<ByteArray>,
        ): Verdict = rig.evaluate(EvaluationRequest.Builder().verifiedPath(path).build())
    }, ;

    abstract fun evaluate(
        rig: EvaluatorRig,
        path: List<ByteArray>,
    ): Verdict
}
