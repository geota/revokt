// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CtStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.ct.SctFixtures.Log
import dev.revokt.engine.ct.SctFixtures.Scripted
import dev.revokt.engine.ct.SctFixtures.Sig
import dev.revokt.engine.ct.SctFixtures.sct
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.evaluate.CtFixtures.ct
import dev.revokt.engine.evaluate.CtFixtures.finding
import dev.revokt.engine.evaluate.CtFixtures.withLogs
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.walker.bytesHash
import dev.revokt.testing.FixtureCert
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** Spec §5.7 "The shadow": CT follows the path each policy reports, and a signature is checked once for both. */
class CtShadowTest {
    private val cw = ConditionWorld()

    /** The condition distrusts this root, so a policy with it reports the path to [b]. */
    private val a = cw.root("A", cw.p256())
    private val b = cw.root("B")
    private val i = cw.ca("I", a)

    /** The issuer again under B, with its key, and with another. */
    private val sameKey = cw.cross(i, b)
    private val otherKey = cw.w.cert("I_B", i.subject, b.subject, cw.w.key(), b.key)

    private val conditioned =
        RevoktPolicy.STRICT
            .newBuilder()
            .distrustWhen(P256_ISSUERS)
            .build()
    private val verifier = Scripted()
    private val logs: DatasetGeneration = CtFixtures.logs().copy(sourceTimestampMillis = NOW)

    private fun leaf(
        vararg scts: ByteArray,
        issuer: FixtureCert = i,
    ): FixtureCert {
        val list = TestSct.extension(TestDer.tlv(0x04, TestSct.list(*scts)))
        return cw.w
            .cert(
                "leaf",
                cw.w.name("leaf.example"),
                issuer.subject,
                cw.w.leafKey(),
                issuer.key,
                extensions = listOf(list),
            ).also { cw.w.verifies(it, otherKey.key) }
    }

    private fun evaluated(
        leaf: FixtureCert,
        second: FixtureCert,
        policy: RevoktPolicy,
        added: List<FixtureCert> = emptyList(),
        list: DatasetGeneration = logs,
    ): Evaluated {
        val anchors = listOf(a, b)
        val f = cw.fixture(listOf(leaf, i, second), anchors)
        return Run(
            f.presented,
            policy,
            withLogs(list),
            origins = cw.origins(anchors, added),
            verifier = verifier,
        ) { Run.decideFixture(f, null, it) }.evaluate(keepAnswers = true)
    }

    /** The leaf is valid for years, so three logs. */
    private val good = leaf(*listOf(Log.A1, Log.A2, Log.B1).map { sct(it, timestamp = NOW) }.toTypedArray())
    private val bad = leaf(sct(Log.A1, Sig.INVALID, timestamp = NOW), sct(Log.B1, Sig.INVALID, timestamp = NOW))

    @Test
    fun `a shadow on the enforced path reuses the answer and checks nothing`() {
        val evaluated = evaluated(good, sameKey, RevoktPolicy.DEFAULT)
        assertEquals(finding(CtStatus.MET), ct(evaluated.verdict))
        assertEquals(3, verifier.calls.size)
        val shadow = assertNotNull(evaluated.shadow(RevoktPolicy.STRICT.form))
        assertIs<Verdict.Accepted>(shadow)
        assertEquals(finding(CtStatus.MET), ct(shadow))
        assertEquals(3, verifier.calls.size)
        // The shadow's own outcomes, over the same answer.
        val open = evaluated(bad, sameKey, RevoktPolicy.DEFAULT)
        assertIs<Verdict.Accepted>(open.verdict)
        assertEquals(
            Rule.CT_UNVERIFIED,
            assertIs<Verdict.Rejected>(open.shadow(RevoktPolicy.STRICT.form)).rejectingRule,
        )
    }

    @Test
    fun `a shadow on its own path checks a signature again only under another issuer key`() {
        for ((second, calls) in listOf(sameKey to 3, otherKey to 6)) {
            verifier.calls.clear()
            val evaluated = evaluated(good, second, RevoktPolicy.DEFAULT)
            val shadow = assertNotNull(evaluated.shadow(conditioned.form))
            assertEquals(
                a.bytesHash,
                evaluated.verdict.path.anchorCertSha256
                    ?.toByteString(),
            )
            assertEquals(b.bytesHash, shadow.path.anchorCertSha256?.toByteString())
            assertEquals(finding(CtStatus.MET), ct(shadow))
            assertEquals(calls, verifier.calls.size, second.label)
            assertEquals(
                calls,
                verifier.calls.mapTo(HashSet()) { it.spki to it.message }.size,
                "each over its own issuer key",
            )
        }
    }

    @Test
    fun `paths to a shipped and to an added root differ, whichever policy reports which`() {
        for (second in listOf(sameKey, otherKey)) {
            // B is the user's: the policy with the condition reports it, and CT has no say there.
            val enforced = evaluated(bad, second, RevoktPolicy.STRICT, added = listOf(b))
            assertEquals(finding(CtStatus.TLS_SCTS_NOT_OBSERVED), ct(enforced.verdict))
            assertNull(ct(assertNotNull(enforced.shadow(conditioned.form))))
            val reverse = evaluated(bad, second, conditioned, added = listOf(b))
            assertNull(ct(reverse.verdict))
            val shadow = assertNotNull(reverse.shadow(RevoktPolicy.STRICT.form))
            assertEquals(finding(CtStatus.TLS_SCTS_NOT_OBSERVED), ct(shadow))
        }
    }

    @Test
    fun `CT never changes the path the other rules chose`() {
        // The first path fails CT under its issuer key, and the second would be excused: the first is reported all the same.
        for (list in listOf(logs, CtFixtures.logs(null))) {
            val v = evaluated(bad, otherKey, RevoktPolicy.STRICT, added = listOf(b), list = list).verdict
            assertEquals(a.bytesHash, v.path.anchorCertSha256?.toByteString())
            assertIs<Verdict.Rejected>(v)
        }
    }
}
