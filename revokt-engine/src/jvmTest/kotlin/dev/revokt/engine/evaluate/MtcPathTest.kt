// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class, dev.revokt.RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.CrliteQueryResult
import dev.revokt.KeyabilityClause
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.parse.Oid
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.FakeFallback
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.fixture
import dev.revokt.engine.walker.keyHash
import dev.revokt.engine.walker.mtcPath
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §5.1 step 3 "MTC path": which found paths are one, and what the decision is then. Both routes a platform path
 * takes ([PlatformRoute]) are run, over BoringSSL's certificates and over synthetic ones that change one part each. A
 * path that is not one is decided as before M5: a leaf outside the keyability profile is `PARSE_FAILED`, and one inside
 * it is queried.
 */
class MtcPathTest {
    /** [path] on every route under `DEFAULT`, whose CRLite answers `NOT_REVOKED`: the verdict and the queries made. */
    private fun onEachRoute(
        path: List<ByteArray>,
        check: (Verdict, Int) -> Unit,
    ) {
        for (route in PlatformRoute.entries) {
            val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
            val verdict = route.evaluate(mtcRig(listOf(path.last()), engine = engine), path)
            check(verdict, engine.queries.size)
        }
    }

    private fun assertMtc(path: List<ByteArray>) =
        onEachRoute(path) { v, queries ->
            assertEquals(setOf(Rule.MTC_UNCHECKED), v.rules)
            assertEquals(PathStatus.FOUND, v.path.status)
            assertEquals(0, queries, "CRLite is not asked")
        }

    private fun assertUnkeyable(path: List<ByteArray>) =
        onEachRoute(path) { v, queries ->
            assertEquals(setOf(Rule.PARSE_FAILED), v.rules)
            assertEquals(PathReason.PRODUCER_UNKEYABLE, v.path.reason)
            assertEquals(emptyList(), keys(v))
            assertEquals(0, queries)
        }

    /** Decided as an ordinary leaf: CRLite is asked, and its answer is the verdict's. */
    private fun assertQueried(path: List<ByteArray>) =
        onEachRoute(path) { v, queries ->
            assertEquals(emptySet(), v.rules)
            assertEquals(1, queries)
        }

    @Test
    fun `BoringSSL's MTC under its CA is FOUND and MTC_UNCHECKED, allowed in DEFAULT and rejected in STRICT`() {
        for (route in PlatformRoute.entries) {
            val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
            val rig = mtcRig(listOf(BoringMtc.ca), engine = engine)
            val v = assertIs<Verdict.Accepted>(route.evaluate(rig, BoringMtc.path), "$route")
            val ca = WalkerCerts.cert(BoringMtc.ca)
            assertEquals(setOf(Rule.MTC_UNCHECKED), v.rules)
            assertEquals(PathStatus.FOUND, v.path.status)
            assertNull(v.path.reason)
            assertEquals(ChainSource.PLATFORM, v.path.source)
            assertEquals(ca.bytesHash, v.path.anchorSha256?.toByteString())
            assertEquals(listOf(ca.spkiHash), keys(v), "the issuer key is kept")
            assertNull(v.crlite)
            assertEquals(emptyList(), engine.queries)

            rig.policy = RevoktPolicy.STRICT
            val strict = assertIs<Verdict.Rejected>(route.evaluate(rig, BoringMtc.path), "$route")
            assertEquals(Rule.MTC_UNCHECKED, strict.rule)
            assertEquals(setOf(Rule.MTC_UNCHECKED), strict.rules)
        }
    }

    @Test
    fun `the failing keyability clause of an MTC stays in the decision's detail`() {
        val rig = mtcRig(listOf(BoringMtc.ca))
        assertEquals(
            KeyabilityClause.NAME,
            rig.detail(PlatformRoute.VERIFIED_PATH.evaluate(rig, BoringMtc.path)).keyabilityClause,
        )
    }

    @Test
    fun `an MTC inside the keyability profile is not asked about either`() {
        val m = MtcWorld(keyable = true)
        assertTrue(WalkerCerts.cert(m.leaf.der).producerKeyable)
        assertMtc(m.path)
    }

    @Test
    fun `the leaf's algorithm alone is not enough - under an ordinary anchor every check applies`() {
        assertQueried(MtcWorld(keyable = true, caExtensions = emptyList()).path)
        assertUnkeyable(MtcWorld(caExtensions = emptyList()).path)
    }

    @Test
    fun `a revoked leaf that carries the MTC algorithm under an ordinary anchor is rejected as REVOKED`() {
        val path = MtcWorld(keyable = true, caExtensions = emptyList()).path
        for (route in PlatformRoute.entries) {
            val rig = mtcRig(listOf(path.last()), engine = StubEngine.always(CrliteQueryResult.REVOKED))
            assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(route.evaluate(rig, path), "$route").rule)
        }
    }

    @Test
    fun `the anchor's extension alone is not enough - an ordinary leaf under an MTC CA is queried`() {
        assertQueried(MtcWorld(keyable = true, leafAlgorithm = "1.2.840.10045.4.3.2").path)
        assertUnkeyable(MtcWorld(leafAlgorithm = "1.2.840.10045.4.3.2").path)
    }

    @Test
    fun `an anchor whose extension is repeated or not critical is no MTC CA`() {
        val notCritical = TestDer.extension(MTC_CA_EXTENSION, TestDer.seq())
        val writtenFalse = TestDer.extension(MTC_CA_EXTENSION, TestDer.seq(), critical = false)
        assertQueried(MtcWorld(keyable = true, caExtensions = listOf(notCritical)).path)
        assertQueried(MtcWorld(keyable = true, caExtensions = listOf(MTC_CA, MTC_CA)).path)
        assertQueried(MtcWorld(keyable = true, caExtensions = listOf(MTC_CA, notCritical)).path)
        // An explicit FALSE is not DER, so no route uses such a path.
        val path = MtcWorld(keyable = true, caExtensions = listOf(writtenFalse)).path
        onEachRoute(path) { v, _ -> assertTrue(Rule.MTC_UNCHECKED !in v.rules, "${v.rules}") }
    }

    @Test
    fun `both algorithms of the leaf must be id-alg-mtcProof with no parameters`() {
        val m = MtcWorld(keyable = true)
        val mtc = TestDer.seq(TestDer.oid(MTC_PROOF))
        val ordinary = TestDer.seq(TestDer.oid("1.2.840.10045.4.3.2"))
        val withNull = TestDer.seq(TestDer.oid(MTC_PROOF), TestDer.tlv(0x05))

        fun leaf(
            tbs: ByteArray,
            outer: ByteArray,
        ) = TestCert(issuer = m.caName, spki = m.leaf.key.spki, tbsSignature = tbs, outerAlgorithm = outer).der
        assertMtc(listOf(leaf(mtc, mtc), m.ca.der))
        for ((tbs, outer) in listOf(
            mtc to ordinary,
            ordinary to mtc,
            mtc to withNull,
            withNull to mtc,
            withNull to withNull,
        )) {
            onEachRoute(listOf(leaf(tbs, outer), m.ca.der)) { v, _ ->
                assertTrue(Rule.MTC_UNCHECKED !in v.rules, "${v.rules}")
            }
        }
    }

    @Test
    fun `a path of one or of three certificates is no MTC path`() {
        val m = MtcWorld(keyable = true)
        val below = m.w.cert("below", m.w.name("below"), m.ca.subject, signer = m.ca.key, extensions = listOf(MTC_CA))
        assertQueried(listOf(m.leaf.der, below.der, m.ca.der))
        // Its own anchor, both an MTC and an MTC CA.
        val both = m.w.cert("both", m.caName, m.caName, sigOid = MTC_PROOF, extensions = listOf(MTC_CA))
        onEachRoute(listOf(both.der)) { v, _ -> assertTrue(Rule.MTC_UNCHECKED !in v.rules, "${v.rules}") }
    }

    @Test
    fun `only an anchor ends an MTC path, and each algorithm field of the leaf counts`() {
        // No route reaches either today: the walk verifies no MTC's link, and two unequal algorithms are not DER.
        val m = MtcWorld(keyable = true)
        val path = m.path.map { WalkerCerts.cert(it) }
        assertTrue(mtcPath(path, TerminalKind.ANCHOR))
        assertFalse(mtcPath(path, TerminalKind.PRELOAD))
        val mtc = TestDer.seq(TestDer.oid(MTC_PROOF))
        val ordinary = TestDer.seq(TestDer.oid("1.2.840.10045.4.3.2"))
        for ((tbs, outer) in listOf(mtc to ordinary, ordinary to mtc)) {
            val leaf = TestCert(issuer = m.caName, spki = m.leaf.key.spki, tbsSignature = tbs, outerAlgorithm = outer)
            assertFalse(mtcPath(listOf(WalkerCerts.cert(leaf.der), path[1]), TerminalKind.ANCHOR))
        }
    }

    @Test
    fun `an SCT extension changes nothing`() {
        val scts = TestDer.extension(Oid.SCT_LIST, TestDer.tlv(0x04, TestDer.bytes(0, 0)))
        assertMtc(MtcWorld(leafExtensions = listOf(scts)).path)
        assertMtc(MtcWorld(keyable = true, leafExtensions = listOf(scts)).path)
    }

    @Test
    fun `a CA that does not parse gives PARSE_FAILED with no key asked`() {
        // Strict-DER TLVs that are not a Certificate.
        assertUnkeyable(listOf(BoringMtc.leaf, TestDer.seq(TestDer.tlv(0x05))))
    }

    @Test
    fun `an MTC leaf that is not strict DER is NOT_DER and an oversize or unreadable one PARSE_FAILED`() {
        val trailing = BoringMtc.leaf + byteArrayOf(0)
        onEachRoute(listOf(trailing, BoringMtc.ca)) { v, _ -> assertEquals(setOf(Rule.NOT_DER), v.rules) }
        val padding = TestDer.extension("2.999.1", ByteArray(RevoktLimits.MAX_CERT_BYTES))
        val oversize = MtcWorld(leafExtensions = listOf(padding)).path
        onEachRoute(oversize) { v, _ ->
            assertEquals(setOf(Rule.PARSE_FAILED), v.rules)
            assertEquals(PathReason.OVERSIZE, v.path.reason)
        }
        onEachRoute(listOf(TestDer.seq(TestDer.tlv(0x05)), BoringMtc.ca)) { v, _ ->
            assertEquals(setOf(Rule.PARSE_FAILED), v.rules)
            assertEquals(PathReason.STRUCTURE, v.path.reason)
        }
    }

    @Test
    fun `the data rules fire beside MTC_UNCHECKED as for any leaf`() {
        for (route in PlatformRoute.entries) {
            val absent = mtcRig(listOf(BoringMtc.ca), generation = snapshot(noGeneration()))
            val v = assertIs<Verdict.Rejected>(route.evaluate(absent, BoringMtc.path), "$route")
            assertEquals(setOf(Rule.NO_DATA, Rule.MTC_UNCHECKED), v.rules)
            assertEquals(Rule.NO_DATA, v.rule)
            val pending = mtcRig(listOf(BoringMtc.ca), generation = snapshot(noGeneration(pending = true)))
            assertEquals(setOf(Rule.MTC_UNCHECKED), route.evaluate(pending, BoringMtc.path).rules)
            val stale = mtcRig(listOf(BoringMtc.ca), RevoktPolicy.STRICT, snapshot(generation(31 * DAY)))
            assertEquals(setOf(Rule.MTC_UNCHECKED, Rule.STALE), route.evaluate(stale, BoringMtc.path).rules)
        }
    }

    @Test
    fun `a spent budget whose fallback path is an MTC path keeps its status, and no key is asked`() {
        val m = MtcWorld()
        val w = m.w
        // Six certificates named like the CA that sign one another: the walk spends its budget among them.
        val signers = List(6) { w.key() }
        val junk = signers.mapIndexed { n, key -> w.cert("J$n", m.caName, m.caName, key) }
        for ((n, j) in junk.withIndex()) {
            w.verifies(m.leaf, j.key)
            signers.forEachIndexed { k, key -> if (k != n) w.verifies(j, key) }
        }
        val f = w.fixture("mtc", "budget", listOf(m.leaf) + junk, listOf(m.ca), ExpectedWalk.budget())
        val engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED)
        val v = Run.of(f, engine = engine, fallback = FakeFallback.finds(m.leaf, m.ca)).evaluate().verdict
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, v.path.status)
        assertEquals(PathReason.EXPLORATION_BUDGET, v.path.reason)
        assertEquals(setOf(Rule.PATH_BUDGET_EXCEEDED, Rule.MTC_UNCHECKED), v.rules)
        assertEquals(listOf(m.ca.keyHash), keys(v))
        assertEquals(emptyList(), engine.queries)
        assertEquals(m.ca.bytesHash, v.path.anchorSha256?.toByteString())
    }
}
