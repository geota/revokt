// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class, dev.revokt.RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EvaluationRequest
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.onecrl.OneCrlSet
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.keyHash
import dev.revokt.engine.walker.lruMap
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.SymVerifier
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * L1 and L2 on an MTC path (onecrl.md §4, spec §5.1 step 3 "MTC path"): each dataset's hit on the MTC or on its CA is
 * the verdict in both presets, and `MTC_UNCHECKED` never takes its place. Then the re-walk: a path it
 * found is never an MTC path, even with a verifier that verifies the link, which revokt does not have.
 */
class MtcRevocationTest {
    private val leaf = WalkerCerts.cert(BoringMtc.leaf)
    private val ca = WalkerCerts.cert(BoringMtc.ca)

    private fun byKey(listed: PathMatchCertificate) =
        PathEvidence { path, i -> if (path[i]?.spkiHash == listed.spkiHash) listOf(null) else emptyList() }

    private fun bySubjectAndKey(c: PathMatchCertificate) =
        OneCrlSet(emptyMap(), mapOf((c.subjectRaw.toByteString() to c.spkiHash) to listOf("rec")))

    /** The CRLSet's serial clause: the certificate's serial under the key of the next one. */
    private val leafSerial =
        PathEvidence { path, i ->
            val serial = path[i]?.serial?.contentEquals(leaf.serial) == true
            if (serial && path.getOrNull(i + 1)?.spkiHash == ca.spkiHash) listOf("serials") else emptyList()
        }

    private val leafIssuerAndSerial =
        OneCrlSet(mapOf((leaf.issuerRaw.toByteString() to leaf.serial.toByteString()) to listOf("rec")), emptyMap())

    @Test
    fun `a denylist, OneCRL or CRLSet hit on the MTC or its CA is the verdict in both presets`() {
        val listings =
            listOf(
                Rule.DENYLIST to byKey(leaf),
                Rule.DENYLIST to byKey(ca),
                Rule.ONECRL to leafIssuerAndSerial,
                Rule.ONECRL to bySubjectAndKey(leaf),
                Rule.ONECRL to bySubjectAndKey(ca),
                Rule.CRLSET to byKey(leaf),
                Rule.CRLSET to byKey(ca),
                Rule.CRLSET to leafSerial,
            )
        for (route in PlatformRoute.entries) {
            for ((n, listing) in listings.withIndex()) {
                val (rule, evidence) = listing
                for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
                    val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
                    val generation = layers(Dataset.valueOf(rule.name) to evidence)
                    val rig = mtcRig(listOf(BoringMtc.ca), policy, generation, engine)
                    val v = assertIs<Verdict.Rejected>(route.evaluate(rig, BoringMtc.path), "$route $n")
                    assertEquals(rule, v.rejectingRule, "$route $n")
                    assertEquals(setOf(rule, Rule.MTC_UNCHECKED), v.firedRules, "$route $n")
                    assertEquals(PathStatus.FOUND, v.path.status)
                    assertEquals(emptyList(), engine.queries)
                }
            }
        }
    }

    @Test
    fun `with no platform path a listed MTC CA in the trust store rejects, and an unlisted one is PARSE_FAILED`() {
        val presented = EvaluationRequest.Builder().presented(listOf(BoringMtc.leaf)).build()
        val unlisted = mtcRig(listOf(BoringMtc.ca), generation = layers(Dataset.DENYLIST to byKey(leaf.issuerless())))
        assertEquals(setOf(Rule.PARSE_FAILED), unlisted.evaluate(presented).firedRules)
        val rig = mtcRig(listOf(BoringMtc.ca), generation = layers(Dataset.DENYLIST to byKey(ca)))
        val v = assertIs<Verdict.Rejected>(rig.evaluate(presented))
        assertEquals(setOf(Rule.DENYLIST, Rule.PARSE_FAILED), v.firedRules)
        assertEquals(PathReason.PRODUCER_UNKEYABLE, v.path.reason)
    }

    @Test
    fun `the dates of a platform MTC path change nothing, with a hit or without one`() {
        for (route in PlatformRoute.entries) {
            for (listed in listOf(null, 0, 1)) {
                fun verdict(
                    ca: ByteArray,
                    leaf: ByteArray,
                ): Verdict {
                    val m = MtcWorld(caValidity = ca, leafValidity = leaf)
                    val hit =
                        listed?.let { byKey(WalkerCerts.cert(m.path[it])) } ?: PathEvidence { _, _ -> emptyList() }
                    val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
                    val rig = mtcRig(listOf(m.ca.der), generation = layers(Dataset.DENYLIST to hit), engine = engine)
                    val v = route.evaluate(rig, m.path)
                    assertEquals(emptyList(), engine.queries)
                    assertEquals(m.ca.bytesHash, v.path.anchorCertSha256?.toByteString())
                    return v
                }
                val expected = setOfNotNull(Rule.MTC_UNCHECKED, Rule.DENYLIST.takeIf { listed != null })
                val dates = listOf(IN_DATE, OUT_OF_DATE)
                for ((ca, leaf) in dates.flatMap { a -> dates.map { a to it } }) {
                    val v = verdict(ca, leaf)
                    val at = "$route, listed $listed, CA in date ${ca === IN_DATE}, leaf ${leaf === IN_DATE}"
                    assertEquals(expected, v.firedRules, at)
                    assertEquals(listed != null, v is Verdict.Rejected, at)
                    assertEquals(PathStatus.FOUND, v.path.status, at)
                    assertEquals(ChainSource.PLATFORM, v.path.source, at)
                }
            }
        }
    }

    /** A certificate like this one whose key is no certificate's here. */
    private fun PathMatchCertificate.issuerless(): PathMatchCertificate =
        object : PathMatchCertificate by this {
            override val spkiHash = byteArrayOf(0).toByteString().sha256()
        }

    /** [m]'s leaf with the platform path [platform], over [anchors]; the walk verifies the links of [m]'s world. */
    private fun stepFour(
        m: MtcWorld,
        platform: List<FixtureCert>,
        anchors: List<FixtureCert>,
        presented: List<FixtureCert>,
        listed: FixtureCert,
        engine: StubEngine,
    ): Verdict {
        val sym = SymVerifier(m.w.ok, emptySet())
        val stores = anchors.map { it.der }
        val ders = presented.map { it.der }
        return Run(ders, snapshot = onecrl(listed), engine = engine) { now ->
            decide(
                ders,
                CandidateIndex(stores),
                WalkerHarness.snapshot(stores),
                DecideContext(
                    sym,
                    emptySet(),
                    lruMap(RevoktLimits.CROSS_CALL_MEMO_ENTRIES),
                    null,
                    now,
                    platformOnly = true,
                    stepFour = StepFour("h.test", PlatformPaths { _, _ -> platform.map { it.der } }),
                ),
            )
        }.evaluate().verdict
    }

    @Test
    fun `an MTC path the re-walk replaces with an ordinary one is decided as ordinary`() {
        for (keyable in listOf(true, false)) {
            val m = MtcWorld(keyable)
            val other = m.w.root("B", "Root B")
            val issuer = m.w.cert("I", m.caName, other.subject, signer = other.key)
            m.w.verifies(m.leaf, issuer.key)
            val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
            val v =
                stepFour(m, listOf(m.leaf, m.ca), listOf(m.ca, other), listOf(m.leaf, issuer), listed = m.ca, engine)
            assertIs<Verdict.Accepted>(v)
            assertEquals(ChainSource.MIXED, v.path.source)
            assertEquals(other.bytesHash, v.path.anchorCertSha256?.toByteString())
            if (keyable) {
                assertEquals(PathStatus.FOUND, v.path.status)
                assertEquals(emptySet(), v.firedRules)
                assertEquals(listOf(issuer.keyHash, m.ca.keyHash), keys(v))
                assertEquals(2, engine.queries.size)
            } else {
                assertEquals(PathReason.PRODUCER_UNKEYABLE, v.path.reason)
                assertEquals(setOf(Rule.PARSE_FAILED), v.firedRules)
                assertEquals(emptyList(), keys(v))
                assertEquals(emptyList(), engine.queries)
            }
        }
    }

    @Test
    fun `a re-walked path with an MTC path's certificates is decided as ordinary`() {
        for (keyable in listOf(true, false)) {
            val m = MtcWorld(keyable)
            val other = m.w.root("B", "Root B")
            val issuer = m.w.cert("I", m.caName, other.subject, signer = other.key)
            m.w.verifies(m.leaf, m.ca.key)
            val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
            val v =
                stepFour(
                    m,
                    listOf(m.leaf, issuer, other),
                    listOf(m.ca, other),
                    listOf(m.leaf, issuer),
                    listed = issuer,
                    engine,
                )
            assertIs<Verdict.Accepted>(v)
            assertEquals(m.ca.bytesHash, v.path.anchorCertSha256?.toByteString())
            if (keyable) {
                assertEquals(emptySet(), v.firedRules)
                assertEquals(listOf(m.ca.keyHash, issuer.keyHash), keys(v))
                assertEquals(2, engine.queries.size)
            } else {
                assertEquals(setOf(Rule.PARSE_FAILED), v.firedRules)
                assertEquals(PathReason.PRODUCER_UNKEYABLE, v.path.reason)
                assertEquals(emptyList(), engine.queries)
            }
        }
    }

    @Test
    fun `an MTC path the re-walk finds nothing better than stays one, and its hit rejects`() {
        val m = MtcWorld()
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val v = stepFour(m, listOf(m.leaf, m.ca), listOf(m.ca), listOf(m.leaf), listed = m.ca, engine)
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.ONECRL, Rule.MTC_UNCHECKED), v.firedRules)
        assertEquals(PathStatus.FOUND, v.path.status)
        assertEquals(listOf(m.ca.keyHash), keys(v))
    }
}
