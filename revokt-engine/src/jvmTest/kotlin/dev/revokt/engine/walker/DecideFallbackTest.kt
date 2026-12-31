// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.FallbackReason
import dev.revokt.Finding
import dev.revokt.NoIssuerReason
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktTestingApi
import dev.revokt.TerminalKind
import dev.revokt.WalkStats
import dev.revokt.engine.walker.ExpectedWalk.Companion.budget
import dev.revokt.engine.walker.ExpectedWalk.Companion.notFound
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureWorld
import dev.revokt.testing.FixtureWorld.Companion.TELETEX_STRING
import dev.revokt.testing.Honest
import dev.revokt.testing.SymOids
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Decision steps 5 and 6 (spec §5.1 decision list, revision 50's step 6; §4's `Finding.Path` fields): a walk `Found`
 * is final; a walk `NotFound` or `Budget` with the PKIX fallback found, failed, threw, skipped or disabled. The fallback
 * is a [FakeFallback] or null (the walker-only harness's disabled path). Steps 1 to 3 are [DecideTest].
 */
@OptIn(RevoktTestingApi::class, RevoktInternalApi::class)
class DecideFallbackTest {
    // Step 5.

    @Test
    fun `a walk Found is final, the fallback never runs, and the first issuer key is the reported path's`() {
        val rows = WalkerFixturesAToR.o() + WalkerFixturesAToR.k()
        for (f in rows) {
            val fallback = FakeFallback.fails()
            val d = WalkerHarness.decide(f, fallback)
            val walk = WalkerHarness.walk(f) as Walk.Found
            assertPath(d, f.toString()) {
                status(PathStatus.FOUND)
                    .pathsFound(1)
                    .reportedPathSha256s(walk.path.certs.map { it.bytesHash.toByteArray() })
                    .terminalKind(TerminalKind.ANCHOR)
                    .anchorCertSha256(
                        walk.path.certs
                            .last()
                            .bytesHash
                            .toByteArray(),
                    ).issuerSpkiSha256s(listOf(walk.leafKey.toByteArray()))
            }
            assertEquals(listOf(walk.path.certs[1].spkiHash), d.issuerKeys, "$f: the one key")
            assertEquals(0, fallback.calls, f.toString())
            assertEquals(emptyList(), d.findings, f.toString())
            assertContentEquals(WalkerCerts.cert(f.presented[0]).serial, d.serial, f.toString())
        }
        // (o): the attacker CA's path is first in the presented order, so its key is the only one (§10 residual 15).
        val (attackerFirst, honestFirst) = WalkerFixturesAToR.o()
        val sub = WalkerHarness.walk(attackerFirst) as Walk.Found
        assertEquals(listOf(sub.leafKey), WalkerHarness.decide(attackerFirst, null).issuerKeys)
        assertTrue(sub.leafKey !in WalkerHarness.decide(honestFirst, null).issuerKeys)
    }

    @Test
    fun `walker (r) the algorithm mismatch finding comes from the parser's flag`() {
        val (oid, nullAbsent) = WalkerFixturesAToR.r()
        assertEquals(listOf(mismatch(0)), WalkerHarness.decide(oid, null).findings)
        assertEquals(emptyList(), WalkerHarness.decide(nullAbsent, null).findings)
    }

    @Test
    fun `walker (n) an unsupported OID on a Found is reported with outcomeDepended false`() {
        for (f in WalkerFixturesAToR.n() + WalkerFixturesAToR.d()) {
            val d = WalkerHarness.decide(f, FakeFallback.fails())
            assertEquals(PathStatus.FOUND, d.path.status, f.toString())
            assertEquals(listOf(unsupported(false)), d.findings, f.toString())
        }
    }

    // Step 6, walk NotFound.

    @Test
    fun `walker (ae) fallback failed is NO_ISSUER with the walker's reason, PLATFORM_ONLY on a binding`() {
        val f = WalkerFixturesS1ToAj.ae().single()
        listOf(false, true).forEach { platformOnly ->
            val fallback = FakeFallback.fails()
            val d = WalkerHarness.decide(f, fallback, platformOnly = platformOnly)
            val at = "platformOnly=$platformOnly"
            assertPath(d, at) {
                status(PathStatus.NO_ISSUER)
                    .noIssuerReason(if (platformOnly) NoIssuerReason.PLATFORM_ONLY else NoIssuerReason.UNANCHORED)
                    .walkerReason(NoIssuerReason.UNANCHORED)
            }
            assertEquals(listOf(notUsed(FallbackReason.FAILED)), d.findings, at)
            assertEquals(1, fallback.calls, at)
        }
    }

    @Test
    fun `a throwing build is a failed fallback that is cached nowhere, and a fatal error propagates`() {
        val f = WalkerFixturesS1ToAj.ae().single()
        listOf(IllegalStateException("x"), StackOverflowError(), NotImplementedError(), AssertionError()).forEach { t ->
            val d = WalkerHarness.decide(f, FakeFallback.throws(t))
            val at = t::class.simpleName.orEmpty()
            assertPath(d, at) {
                status(PathStatus.NO_ISSUER)
                    .noIssuerReason(NoIssuerReason.UNANCHORED)
                    .walkerReason(NoIssuerReason.UNANCHORED)
            }
            assertEquals(listOf(notUsed(FallbackReason.FAILED)), d.findings, at)
        }
        assertFailsWith<OutOfMemoryError> { WalkerHarness.decide(f, FakeFallback.throws(OutOfMemoryError())) }
        assertFailsWith<InternalError> { WalkerHarness.decide(f, FakeFallback.throws(InternalError())) }
    }

    @Test
    fun `walk NotFound and a fallback path is Found with usedFallback and the fallback key`() {
        with(Honest(leafExtensions = listOf(sctExtension()))) {
            val fake = w.cert("F", intermediate.subject, w.name("Attacker"))
            w.verifies(leaf, fake.key)
            val f = fixture("fb", presented = listOf(leaf, fake), walk = notFound(NoIssuerReason.UNANCHORED))
            val fallback = FakeFallback.finds(leaf, intermediate, root)
            val d = WalkerHarness.decide(f, fallback, platformOnly = true)
            assertLeafQuery(d, leaf, "fallback found")
            assertPath(d, "fallback found") {
                status(PathStatus.FOUND)
                    .walkerReason(NoIssuerReason.UNANCHORED)
                    .usedFallback(true)
                    .pathsFound(1)
                    .reported(leaf, intermediate, root)
                    .keys(intermediate)
            }
            assertEquals(emptyList(), d.findings)
            val (chain, snapshot, now) = fallback.seen!!
            assertEquals(
                f.presented.map { it.toByteString() },
                chain.map { it.toByteString() },
                "the raw presented chain",
            )
            assertEquals(WalkerHarness.SNAPSHOT_ID, snapshot.id)
            assertEquals(WalkerHarness.NOW, now)

            // A path must end at an anchor by bytes (#253's review): the leaf alone (it is no anchor, or step 2 would
            // have decided), the leaf and an end entity, and the leaf and its intermediate without the root (a builder
            // returning CertPath.getCertificates()) all fail, as do an empty path and an unparseable issuer.
            val ee = w.cert("EE", intermediate.subject, root.subject, w.leafKey(), signer = root.key)
            for ((case, answer) in listOf(
                "empty" to emptyList(),
                "unparseable issuer" to listOf(leaf.der, garbage(9)),
                "the leaf alone" to listOf(leaf.der),
                "the leaf and an end entity" to listOf(leaf.der, ee.der),
                "the leaf and its intermediate, no anchor" to listOf(leaf.der, intermediate.der),
            )) {
                val d2 = WalkerHarness.decide(f, FakeFallback { answer })
                assertEquals(PathStatus.NO_ISSUER, d2.path.status, case)
                assertEquals(listOf(notUsed(FallbackReason.FAILED)), d2.findings, case)
            }

            // The builder gets copies: changing them leaves the caller's chain as it was.
            val before = f.presented.map { it.copyOf() }
            WalkerHarness.decide(f, FakeFallback { chain2 -> chain2.forEach { it.fill(0) }.let { null } })
            assertEquals(before.map { it.toByteString() }, f.presented.map { it.toByteString() })
        }
    }

    @Test
    fun `a fallback path that does not start with the presented leaf, or holds a null, is a failed fallback`() {
        with(Honest()) {
            val fake = w.cert("F", intermediate.subject, w.name("Attacker"))
            w.verifies(leaf, fake.key)
            val f = fixture("fb", presented = listOf(leaf, fake), walk = notFound(NoIssuerReason.UNANCHORED))
            // A consumer builder's path for another leaf under the honest issuer must not key this leaf.
            val other =
                w.cert(
                    "L2",
                    w.name("other.example"),
                    intermediate.subject,
                    signer = intermediate.key,
                    key = w.leafKey(),
                )
            val cases =
                listOf(
                    "another leaf first" to FakeFallback.finds(other, intermediate, root),
                    "the issuer first" to FakeFallback.finds(intermediate, root),
                    "a null element" to FakeFallback { java.util.Arrays.asList(leaf.der, null, root.der) },
                    "a null leaf" to FakeFallback { java.util.Arrays.asList(null, intermediate.der, root.der) },
                )
            for ((case, fallback) in cases) {
                val d = WalkerHarness.decide(f, fallback)
                assertPath(d, case) {
                    status(PathStatus.NO_ISSUER)
                        .noIssuerReason(NoIssuerReason.UNANCHORED)
                        .walkerReason(NoIssuerReason.UNANCHORED)
                }
                assertEquals(listOf(notUsed(FallbackReason.FAILED)), d.findings, case)
                assertEquals(1, fallback.calls, case)
            }
        }
    }

    @Test
    fun `a fallback path through an intermediate that is not a CA, or does not parse, is a failed fallback`() {
        with(Honest()) {
            // (aq)'s attack, through step 6: F is an end entity under the root, C a CA for a recovered key F signed.
            val f = w.cert("F", w.name("attacker.example"), root.subject, w.leafKey(), signer = root.key)
            val c = w.cert("C", intermediate.subject, f.subject, signer = f.key).also { w.verifies(leaf, it.key) }
            val attack = fixture("fb-ca", presented = listOf(leaf, c, f), walk = notFound(NoIssuerReason.UNANCHORED))
            val cases =
                listOf(
                    "an end entity between the leaf and the anchor" to FakeFallback.finds(leaf, c, f, root),
                    "an end entity right above the leaf" to FakeFallback.finds(leaf, f, root),
                    "an intermediate that does not parse" to
                        FakeFallback { listOf(leaf.der, c.der, byteArrayOf(0x30, 0x00), root.der) },
                )
            for ((case, fallback) in cases) {
                val d = WalkerHarness.decide(attack, fallback)
                assertPath(d, case) {
                    status(PathStatus.NO_ISSUER)
                        .noIssuerReason(NoIssuerReason.UNANCHORED)
                        .walkerReason(NoIssuerReason.UNANCHORED)
                }
                assertEquals(listOf(notUsed(FallbackReason.FAILED)), d.findings, case)
                assertEquals(emptyList(), d.issuerKeys, case)
            }
            // The control: the same builder with only CA intermediates is used, keyed by C.
            val control = WalkerHarness.decide(attack, FakeFallback.finds(leaf, c, root))
            assertEquals(PathStatus.FOUND, control.path.status)
            assertEquals(true, control.detail.usedFallback)
            assertEquals(listOf(c.keyHash), control.issuerKeys)
            // A path of the leaf and its anchor alone has no intermediate to check.
            val short = WalkerHarness.decide(attack, FakeFallback.finds(leaf, root))
            assertEquals(PathStatus.FOUND, short.path.status)
        }
    }

    @Test
    fun `a fallback path breaking pathLen, keyCertSign, extKeyUsage or nameConstraints is a failed fallback`() {
        with(Honest(leafExtensions = listOf(WalkerFixturesAs.san(WalkerFixturesAs.dns("leaf.example"))))) {
            fun ca(
                label: String,
                issuer: FixtureCert,
                vararg extensions: ByteArray,
            ): FixtureCert =
                w.cert(
                    label,
                    intermediate.subject,
                    issuer.subject,
                    signer = issuer.key,
                    extensions = extensions.toList(),
                )

            val alone = fixture("fb-rules", presented = listOf(leaf), walk = notFound(NoIssuerReason.NO_CANDIDATE))
            val s =
                w.cert(
                    "S",
                    w.name("Sub-CA"),
                    root.subject,
                    w.leafKey(),
                    signer = root.key,
                    extensions = listOf(WalkerFixturesAr.caWithPathLen(0)),
                )
            val c = w.cert("C", intermediate.subject, s.subject, signer = s.key)
            val otherOnly = WalkerFixturesAs.nameConstraints(permitted = listOf(WalkerFixturesAs.dns("other.example")))
            val emailOnly = ca("IE", root, WalkerFixturesAr.eku("1.3.6.1.5.5.7.3.4"))
            val clientOnly = ca("IC", root, WalkerFixturesAr.eku("1.3.6.1.5.5.7.3.2"))
            val refused =
                listOf(
                    "pathLenConstraint 0 with a CA under it" to FakeFallback.finds(leaf, c, s, root),
                    "keyUsage without keyCertSign" to
                        FakeFallback.finds(leaf, ca("IK", root, WalkerFixturesAr.keyUsage(0x07, 0x80)), root),
                    "extKeyUsage without serverAuth" to FakeFallback.finds(leaf, emailOnly, root),
                    "an intermediate's nameConstraints" to FakeFallback.finds(leaf, ca("INC", root, otherOnly), root),
                    "an anchor that does not parse" to
                        FakeFallback { listOf(leaf.der, intermediate.der, byteArrayOf(0x30, 0x00)) },
                )
            for ((case, fallback) in refused) {
                val d = WalkerHarness.decide(alone, fallback)
                assertEquals(PathStatus.NO_ISSUER, d.path.status, case)
                assertEquals(listOf(notUsed(FallbackReason.FAILED)), d.findings, case)
                assertEquals(emptyList(), d.issuerKeys, case)
            }
            // The controls: pathLen 0 directly over the leaf, the honest path, and clientAuth for a client request.
            for (used in listOf(FakeFallback.finds(leaf, s, root), FakeFallback.finds(leaf, intermediate, root))) {
                assertEquals(PathStatus.FOUND, WalkerHarness.decide(alone, used).path.status)
            }
            val client =
                WalkerHarness.decide(
                    alone,
                    FakeFallback.finds(leaf, clientOnly, root),
                    requiredEku = RequiredEku.CLIENT_AUTH,
                )
            assertEquals(PathStatus.FOUND, client.path.status, "the request's purpose is read on the fallback path")
            assertEquals(
                PathStatus.NO_ISSUER,
                WalkerHarness.decide(alone, FakeFallback.finds(leaf, clientOnly, root)).path.status,
            )

            val permitsLeaf = WalkerFixturesAs.nameConstraints(permitted = listOf(WalkerFixturesAs.dns("leaf.example")))
            val admitted = WalkerHarness.decide(alone, FakeFallback.finds(leaf, ca("IP", root, permitsLeaf), root))
            assertEquals(PathStatus.FOUND, admitted.path.status, "nameConstraints that admit the leaf")
        }
    }

    @Test
    fun `a fallback path that spends the name-constraint budget is a failed fallback`() {
        // (as)'s budget case on the fallback path: 500 leaf names against 501 subtrees, each name inside the last.
        val names = List(500) { WalkerFixturesAs.dns("n$it.leaf.example") }
        val subtrees = List(500) { WalkerFixturesAs.dns("s$it.leaf.example") } + WalkerFixturesAs.dns("leaf.example")
        with(
            Honest(
                leafExtensions = listOf(WalkerFixturesAs.san(*names.toTypedArray())),
                intermediateExtensions = listOf(WalkerFixturesAs.nameConstraints(permitted = subtrees)),
            ),
        ) {
            val alone = fixture("fb-budget", presented = listOf(leaf), walk = notFound(NoIssuerReason.NO_CANDIDATE))
            val d = WalkerHarness.decide(alone, FakeFallback.finds(leaf, intermediate, root))
            assertEquals(PathStatus.NO_ISSUER, d.path.status)
            assertEquals(listOf(notUsed(FallbackReason.FAILED)), d.findings)
        }
    }

    @Test
    fun `a fallback path whose names fill the name-constraint budget and no more is used`() {
        val names = List(500) { WalkerFixturesAs.dns("n$it.example") }
        with(
            Honest(
                leafExtensions = listOf(WalkerFixturesAs.san(*names.toTypedArray())),
                intermediateExtensions = listOf(WalkerFixturesAs.nameConstraints(permitted = names)),
            ),
        ) {
            val alone = fixture("fb-budget", presented = listOf(leaf), walk = notFound(NoIssuerReason.NO_CANDIDATE))
            val d = WalkerHarness.decide(alone, FakeFallback.finds(leaf, intermediate, root))
            assertEquals(PathStatus.FOUND, d.path.status)
        }
    }

    @Test
    fun `UNSUPPORTED_ALGORITHM needs the leaf's own unsupported OID against a related candidate, off the bindings`() {
        with(Honest()) {
            val leafU =
                w.cert(
                    "LU",
                    w.name("leaf.example"),
                    intermediate.subject,
                    sigOid = SymOids.UNSUPPORTED_SIGNATURE,
                    key = w.leafKey(),
                )
            w.verifies(leafU, intermediate.key)
            val f =
                fixture(
                    "iu",
                    presented = listOf(leafU, intermediate),
                    walk = notFound(NoIssuerReason.ALL_CANDIDATES_INVALID),
                )
            val fallbacks = listOf(FakeFallback.fails() to FallbackReason.FAILED, null to FallbackReason.DISABLED)
            // On a trust-manager binding the platform accepted the chain: NO_ISSUER(PLATFORM_ONLY) whatever the
            // label, with the walker's reason and the OID kept.
            val labels = listOf(false to NoIssuerReason.UNSUPPORTED_ALGORITHM, true to NoIssuerReason.PLATFORM_ONLY)
            fallbacks.forEach { (fallback, reason) ->
                labels.forEach { (platformOnly, label) ->
                    val at = "$reason platformOnly=$platformOnly"
                    val d = WalkerHarness.decide(f, fallback, platformOnly = platformOnly)
                    assertPath(d, at) {
                        status(PathStatus.NO_ISSUER)
                            .noIssuerReason(label)
                            .walkerReason(NoIssuerReason.ALL_CANDIDATES_INVALID)
                    }
                    assertEquals(listOf(unsupported(!platformOnly), notUsed(reason)), d.findings, at)
                }
            }
            // Over FALLBACK_MAX_PRESENTED the chain length decides first: PATH_BUDGET_EXCEEDED, the OID reported.
            val fillers = List(7) { w.cert("F$it", w.name("Filler $it"), w.name("Filler issuer $it")) }
            val long =
                fixture(
                    "iu",
                    "9 presented",
                    listOf(leafU, intermediate) + fillers,
                    notFound(NoIssuerReason.ALL_CANDIDATES_INVALID),
                )
            val skipped = WalkerHarness.decide(long, FakeFallback.fails())
            assertPath(skipped, "9 presented") {
                status(PathStatus.PATH_BUDGET_EXCEEDED)
                    .reason(PathReason.FALLBACK_LIMIT)
                    .walkerReason(NoIssuerReason.ALL_CANDIDATES_INVALID)
            }
            assertEquals(listOf(unsupported(false), notUsed(FallbackReason.SKIPPED)), skipped.findings)
            // A related candidate's own key OID is server-chosen and never relabels NO_ISSUER.
            val decoy =
                w.cert(
                    "D",
                    intermediate.subject,
                    root.subject,
                    w.key(SymOids.UNSUPPORTED_KEY),
                    signer = root.key,
                )
            val g = fixture("iu", "decoy", listOf(leaf, decoy), notFound(NoIssuerReason.ALL_CANDIDATES_INVALID))
            val d = WalkerHarness.decide(g, FakeFallback.fails())
            assertPath(d, "unsupported key decoy") {
                status(PathStatus.NO_ISSUER)
                    .noIssuerReason(NoIssuerReason.ALL_CANDIDATES_INVALID)
                    .walkerReason(NoIssuerReason.ALL_CANDIDATES_INVALID)
            }
            assertEquals(listOf(notUsed(FallbackReason.FAILED)), d.findings)
        }
        // (z): an unrelated unsupported key OID records nothing either.
        val z = WalkerHarness.decide(WalkerFixturesS1ToAj.z().single(), FakeFallback.fails())
        assertEquals(PathStatus.NO_ISSUER, z.path.status)
        assertEquals(listOf(notUsed(FallbackReason.FAILED)), z.findings)
    }

    @Test
    fun `walker (af) 9 presented and NotFound is PATH_BUDGET_EXCEEDED, SKIPPED or with the fallback off DISABLED`() {
        val f = WalkerFixturesS1ToAj.af().single()
        assertEquals(9, f.presented.size)
        val fallbacks = listOf(FakeFallback.finds() to FallbackReason.SKIPPED, null to FallbackReason.DISABLED)
        fallbacks.forEach { (fallback, reason) ->
            listOf(false, true).forEach { platformOnly ->
                listOf(true, false).forEach { harness ->
                    val at = "$reason platformOnly=$platformOnly harness=$harness"
                    val d = WalkerHarness.decide(f, fallback, platformOnly = platformOnly, harness = harness)
                    assertPath(d, at) {
                        status(PathStatus.PATH_BUDGET_EXCEEDED)
                            .reason(PathReason.FALLBACK_LIMIT)
                            .walkerReason(NoIssuerReason.UNANCHORED)
                    }
                    assertEquals(PathReason.FALLBACK_LIMIT, d.path.reason, at)
                    assertEquals(listOf(notUsed(reason)), d.findings, at)
                }
            }
            assertEquals(0, fallback?.calls ?: 0, "a skipped fallback is never called")
        }
    }

    @Test
    fun `FALLBACK_MAX_PRESENTED presented certificates still run the fallback`() {
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val i = w.cert("I", w.name("Intermediate"), root.subject)
        val leaf = w.cert("L", w.name("leaf.example"), i.subject, signer = i.key, key = w.leafKey())
        val fillers =
            List(
                RevoktLimits.FALLBACK_MAX_PRESENTED - 2,
            ) { w.cert("F$it", w.name("Filler $it"), w.name("Filler issuer $it")) }
        val f =
            w.fixture(
                "af",
                "8 presented",
                listOf(leaf, i) + fillers,
                listOf(root),
                notFound(NoIssuerReason.UNANCHORED),
            )
        val fallback = FakeFallback.fails()
        val d = WalkerHarness.decide(f, fallback)
        assertEquals(1, fallback.calls)
        assertEquals(PathStatus.NO_ISSUER, d.path.status)
        assertEquals(listOf(notUsed(FallbackReason.FAILED)), d.findings)
    }

    @Test
    fun `fallback disabled and NotFound within FALLBACK_MAX_PRESENTED is NO_ISSUER, PLATFORM_ONLY on a binding`() {
        val f = WalkerFixturesS1ToAj.ae().single()
        listOf(false, true).forEach { platformOnly ->
            val d = WalkerHarness.decide(f, null, platformOnly = platformOnly)
            assertPath(d, "platformOnly=$platformOnly") {
                status(PathStatus.NO_ISSUER)
                    .noIssuerReason(if (platformOnly) NoIssuerReason.PLATFORM_ONLY else NoIssuerReason.UNANCHORED)
                    .walkerReason(NoIssuerReason.UNANCHORED)
            }
            assertEquals(listOf(notUsed(FallbackReason.DISABLED)), d.findings)
        }
    }

    // Step 6, walk Budget.

    /**
     * (ad)'s shape for decide: the honest I unrelated to the leaf by encoding, six same-name, mutually cross-signing
     * junk ahead, `Budget`. The TeletexString is I's subject, as in the harness row (ad), and the leaf has no AKI,
     * which keeps the leaf keyable and the relation test name-only.
     */
    private fun adShape(): Pair<WalkerFixture, Honest> {
        val w = FixtureWorld()
        val h =
            Honest(w, leafIssuer = w.name("Intermediate"), intermediateSubject = w.name("Intermediate", TELETEX_STRING))
        val name = w.name("Intermediate")
        val keys = List(6) { w.key() }
        val junk = keys.mapIndexed { n, k -> w.cert("J$n", name, name, k) }
        for ((n, j) in junk.withIndex()) {
            w.verifies(h.leaf, j.key)
            keys.forEachIndexed { m, k -> if (m != n) w.verifies(j, k) }
        }
        val walk = budget().copy(candidatesExplored = RevoktLimits.MAX_EXPLORED)
        val f = w.fixture("ad", "decide", listOf(h.leaf) + junk + h.intermediate, listOf(h.root), walk)
        WalkerHarness.check(f)
        return f to h
    }

    @Test
    fun `walker (ad) Budget with a fallback path keys the fallback's key alone, and none with the fallback off`() {
        val (f, h) = adShape()
        assertEquals(RevoktLimits.FALLBACK_MAX_PRESENTED, f.presented.size)
        val fallback = FakeFallback.finds(*h.path.toTypedArray())
        val d = WalkerHarness.decide(f, fallback, platformOnly = true)
        assertPath(d, "enabled") {
            status(PathStatus.PATH_BUDGET_EXCEEDED)
                .reason(PathReason.EXPLORATION_BUDGET)
                .usedFallback(true)
                .reported(*h.path.toTypedArray())
                .keys(h.intermediate)
        }
        assertEquals(RevoktLimits.MAX_EXPLORED, d.detail.walkStats.candidatesExplored)
        assertEquals(d.detail.reportedPathSha256s, d.reportedPath.map { it?.bytesHash })
        assertEquals(emptyList(), d.findings)
        assertEquals(1, fallback.calls)
        listOf(null to FallbackReason.DISABLED, FakeFallback.fails() to FallbackReason.FAILED).forEach { (fb, reason) ->
            val off = WalkerHarness.decide(f, fb, platformOnly = true)
            assertPath(off, "$reason") { status(PathStatus.PATH_BUDGET_EXCEEDED).reason(PathReason.EXPLORATION_BUDGET) }
            assertEquals(listOf(notUsed(reason)), off.findings, "$reason")
        }
        val threw = WalkerHarness.decide(f, FakeFallback.throws(IllegalStateException()))
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, threw.path.status)
        assertEquals(listOf(notUsed(FallbackReason.FAILED)), threw.findings)
    }

    @Test
    fun `harness rows (ac) and (ad) keep the leaf inside the keyability profile, so decide walks them`() {
        // Revision 56 (the maintainer's decision): the TeletexString is on I's subject, not the leaf's issuer field
        // (K5), and the leaf's AKI is a keyIdentifier, not the issuer-and-serial form (K8).
        for (f in WalkerFixturesS1ToAj.ac() + WalkerFixturesS1ToAj.ad()) {
            assertEquals(null, WalkerCerts.cert(f.presented[0]).keyabilityClause, f.toString())
            assertTrue(WalkerHarness.decide(f, null).path.status != PathStatus.PARSE_FAILED, f.toString())
        }
    }

    /**
     * Firefox's candidate order at the leaf (spec §5.1 `related`): `MAX_EXPLORED` store anchors named like the leaf's
     * issuer come before the presented intermediate S, which would be the 257th exploration and is never explored. A
     * walk `Budget` carries no path, so only a fallback path's key is evaluated, and the fallback path is the reported
     * one; with the fallback failed or disabled no key is.
     */
    @Test
    fun `walker (ap) a walk Budget behind MAX_EXPLORED same-name store anchors keys only the fallback's path`() {
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val name = w.name("Intermediate")
        val sub = w.cert("S", name, root.subject, signer = root.key)
        val leaf =
            w.cert(
                "L",
                w.name("leaf.example"),
                name,
                signer = sub.key,
                extensions = listOf(sctExtension()),
                key = w.leafKey(),
            )
        val junk = List(RevoktLimits.MAX_EXPLORED) { w.cert("A$it", name, w.name("Junk issuer $it")) }
        val f = w.fixture("budget", "", listOf(leaf, sub), listOf(root) + junk, budget())
        WalkerHarness.check(f)
        val cases =
            listOf(
                "found" to FakeFallback.finds(leaf, sub, root),
                "failed" to FakeFallback.fails(),
                "disabled" to null,
            )
        for ((case, fallback) in cases) {
            val d = WalkerHarness.decide(f, fallback)
            val used = case == "found"
            assertPath(d, case) {
                status(PathStatus.PATH_BUDGET_EXCEEDED)
                    .reason(PathReason.EXPLORATION_BUDGET)
                    .usedFallback(used)
                    .pathsFound(0)
                if (used) reported(leaf, sub, root).keys(sub)
            }
            val reason = if (fallback == null) FallbackReason.DISABLED else FallbackReason.FAILED
            assertEquals(if (used) emptyList() else listOf(notUsed(reason)), d.findings, case)
            assertLeafQuery(d, leaf, case)
            assertEquals(RevoktLimits.MAX_EXPLORED, d.detail.walkStats.candidatesExplored, case)
        }
    }

    @Test
    fun `walker (ah) a walk out of its budget is PATH_BUDGET_EXCEEDED with reason EXPLORATION_BUDGET`() {
        val f = WalkerFixturesS1ToAj.ah().single()
        assertIs<Walk.Budget>(WalkerHarness.walk(f))
        val d = WalkerHarness.decide(f, null)
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, d.path.status)
        assertEquals(PathReason.EXPLORATION_BUDGET, d.path.reason)
    }

    @Test
    fun `walker (i) the harness walks a chain over MAX_PRESENTED, and its fallback is SKIPPED or DISABLED`() {
        val f = WalkerFixturesAToR.i().last()
        assertTrue(f.presented.size > RevoktLimits.MAX_PRESENTED)
        val fallbacks = listOf(FakeFallback.finds() to FallbackReason.SKIPPED, null to FallbackReason.DISABLED)
        fallbacks.forEach { (fallback, reason) ->
            val d = WalkerHarness.decide(f, fallback)
            assertPath(d, "$reason") { status(PathStatus.PATH_BUDGET_EXCEEDED).reason(PathReason.EXPLORATION_BUDGET) }
            assertEquals(listOf(notUsed(reason)), d.findings)
            assertEquals(0, fallback?.calls ?: 0)
        }
        // On every trust-manager path the same chain is cut at step 3, with no walk.
        val (cut, calls) = cutDecision(f, FakeFallback.fails())
        assertEquals(PathReason.EXPLORATION_BUDGET, cut.path.reason)
        assertEquals(WalkStats(0, 0), cut.detail.walkStats)
        assertEquals(0, calls)
        assertEquals(emptyList(), cut.findings)
    }

    @Test
    fun `decide requires the leaf`() {
        val f = WalkerFixturesS1ToAj.ae().single()
        assertFailsWith<IllegalArgumentException> {
            WalkerHarness.decide(WalkerFixture("empty", "", emptyList(), f.snapshot, f.ok, f.walk), null)
        }
    }
}
