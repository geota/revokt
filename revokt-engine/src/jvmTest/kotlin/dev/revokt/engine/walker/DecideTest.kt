// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.DerClause
import dev.revokt.FallbackReason
import dev.revokt.Finding
import dev.revokt.KeyabilityClause
import dev.revokt.NoIssuerReason
import dev.revokt.ParseReason
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktTestingApi
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.WalkStats
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.ExpectedWalk.Companion.notFound
import dev.revokt.testing.FixtureWorld
import dev.revokt.testing.Honest
import dev.revokt.testing.SymOids
import dev.revokt.testing.WalkerRowsAs
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * Decision steps 1 to 3 and the parse findings (spec §5.1 decision list, revision 50's step 6; §4's `Finding.Path` fields; §5.5; §9.2 D8),
 * over the §9 walker fixtures and small worlds of their own.
 * Steps 5 and 6 are [DecideFallbackTest]. Each test asserts the whole `Finding.Path` the outcome
 * defines, the findings, whether the fallback ran and whether its `build` threw. The fallback is a [FakeFallback]
 * (found, failed, threw, skipped) or disabled (null), as in the walker-only harness.
 */
@OptIn(RevoktTestingApi::class, RevoktInternalApi::class)
class DecideTest {
    // Step 2.

    @Test
    fun `walker (x) self-signed anchor as server certificate is Found with the leaf's own key`() {
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val junk = List(RevoktLimits.MAX_PRESENTED) { w.cert("J$it", w.name("Junk $it"), w.name("Junk issuer $it")) }
        val cases = listOf("alone" to listOf(root), "ahead of 64 more certificates" to listOf(root) + junk)
        cases.forEach { (case, chain) ->
            val fallback = FakeFallback.fails()
            val f = w.fixture("x", case, chain, listOf(root), notFound(NoIssuerReason.NO_CANDIDATE))
            val (d, calls) = cutDecision(f, fallback)
            assertPath(d, case) { status(PathStatus.FOUND).pathsFound(1).reported(root).keys(root) }
            assertEquals(WalkStats(0, 0), d.detail.walkStats, case)
            assertEquals(emptyList(), d.findings, case)
            assertEquals(0, calls, "$case: no walk")
            assertEquals(0, fallback.calls, "$case: no fallback")
            assertContentEquals(WalkerCerts.cert(root.der).serial, d.serial, case)
        }
    }

    @Test
    fun `step 2 decides before step 3 for an anchor leaf outside the keyability profile`() {
        val w = FixtureWorld()
        val name = w.name("Unkeyable root")
        val key = w.key()
        val root = w.cert("R", name, name, key, signer = key)
        assertEquals(KeyabilityClause.KEY, WalkerCerts.cert(root.der).keyabilityClause)
        val d =
            WalkerHarness.decide(
                w.fixture("x", "", listOf(root), listOf(root), notFound(NoIssuerReason.NO_CANDIDATE)),
                null,
            )
        assertPath(d, "unkeyable anchor leaf") { status(PathStatus.FOUND).pathsFound(1).reported(root).keys(root) }
    }

    // Step 3.

    @Test
    fun `step 3 checks MAX_CERT_BYTES before the parse, and bytes that are not DER are NOT_DER`() {
        val h0 = Honest()
        listOf(
            "over the cap" to (garbage(RevoktLimits.MAX_CERT_BYTES + 1) to ParseReason.OVERSIZE),
            "at the cap" to (garbage(RevoktLimits.MAX_CERT_BYTES) to null),
            "short" to (garbage(3) to null),
            "DER-clean, not a Certificate" to (nestedInSequence(h0.leaf.der) to ParseReason.STRUCTURE),
        ).forEach { (case, input) ->
            val (leaf, reason) = input
            val h = Honest()
            val fallback = FakeFallback.fails()
            val f = h.fixture("step3", case, listOf(h.leaf), notFound(NoIssuerReason.NO_CANDIDATE))
            val presented = listOf(leaf, h.intermediate.der)
            val d = WalkerHarness.decide(WalkerFixture(f.id, case, presented, f.snapshot, f.ok, f.walk), fallback)
            assertPath(d, case) {
                if (reason == null) {
                    status(PathStatus.NOT_DER).derClause(DerClause.HEADER)
                } else {
                    status(PathStatus.PARSE_FAILED).parseReason(reason)
                }
            }
            assertNull(d.serial, case)
            assertEquals(emptyList(), d.scts, case)
            assertEquals(emptyList(), d.findings, case)
            assertEquals(0, fallback.calls, case)
        }
    }

    @Test
    fun `a K5 leaf is PRODUCER_UNKEYABLE with clause NAME, walked, never queried, and a K7 issuer is kept`() {
        // §9 Rule model item (the verdict half, crlite == null, is #133's): a TeletexString name fails K5 (a K6 time is now
        // NOT_DER, strict DER coming first).
        with(Honest()) {
            val leaf6 =
                w.cert(
                    "L6",
                    k5Name("leaf.example"),
                    intermediate.subject,
                    signer = intermediate.key,
                    key = w.leafKey(),
                )
            assertEquals(KeyabilityClause.NAME, WalkerCerts.cert(leaf6.der).keyabilityClause)
            val fallback = FakeFallback.finds(leaf6, intermediate, root)
            val (d, calls) =
                cutDecision(
                    fixture("k6", "leaf", listOf(leaf6, intermediate), notFound(NoIssuerReason.NO_CANDIDATE)),
                    fallback,
                )
            // From M2 (B139) it is walked like any leaf, so step 8's L1/L2 layer tests the path found; no key is kept.
            assertPath(d, "K5 leaf") {
                status(PathStatus.PARSE_FAILED)
                    .parseReason(ParseReason.PRODUCER_UNKEYABLE)
                    .keyabilityClause(KeyabilityClause.NAME)
                    .pathsFound(1)
                    .reported(leaf6, intermediate, root)
            }
            assertEquals(2, calls, "walked: leaf/I, I/root")
            assertEquals(0, fallback.calls, "the walk found a path, so no fallback")
            assertNull(d.serial, "never queried")
            assertEquals(emptyList(), d.scts, "never queried")
            assertEquals(emptyList(), d.findings)
        }
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        // An issuer under the fixtures' private-arc key fails K7; a K5 name would fail the leaf's issuer too.
        val i6 = w.cert("I6", w.name("Intermediate"), root.subject, signer = root.key)
        val leaf = w.cert("L", w.name("leaf.example"), i6.subject, signer = i6.key, key = w.leafKey())
        assertEquals(KeyabilityClause.KEY, WalkerCerts.cert(i6.der).keyabilityClause)
        val d =
            WalkerHarness.decide(
                w.fixture("k6", "issuer", listOf(leaf, i6), listOf(root), notFound(NoIssuerReason.NO_CANDIDATE)),
                null,
            )
        assertPath(d, "K5 issuer") {
            status(PathStatus.FOUND)
                .pathsFound(1)
                .reported(leaf, i6, root)
                .keys(i6)
        }
    }

    @Test
    fun `walker (ag) more than MAX_PRESENTED certificates is EXPLORATION_BUDGET without a walk`() {
        val sizes = listOf(RevoktLimits.MAX_PRESENTED to false, RevoktLimits.MAX_PRESENTED + 1 to true, 70 to true)
        sizes.forEach { (size, cut) ->
            with(Honest()) {
                val presented = listOf(leaf) + junk(size - 2) + intermediate
                val fallback = FakeFallback.fails()
                val f = fixture("ag", "$size presented", presented, notFound(NoIssuerReason.NO_CANDIDATE))
                val (d, calls) = cutDecision(f, fallback)
                val at = "$size presented"
                if (cut) {
                    assertPath(d, at) {
                        status(PathStatus.PATH_BUDGET_EXCEEDED).reason(PathReason.EXPLORATION_BUDGET)
                    }
                    assertEquals(0, calls, "$at: no walk")
                    assertEquals(emptyList(), d.findings, "$at: no FallbackNotUsed")
                    assertContentEquals(WalkerCerts.cert(leaf.der).serial, d.serial, at)
                } else {
                    assertEquals(PathStatus.FOUND, d.path.status, at)
                }
                assertEquals(0, fallback.calls, at)
            }
        }
    }

    @Test
    fun `MAX_PRESENTED_BYTES counts the raw chain before any candidate is dropped`() {
        listOf(0L to false, 1L to true).forEach { (over, cut) ->
            with(Honest()) {
                val head = leaf.der.size + intermediate.der.size
                val rest = RevoktLimits.MAX_PRESENTED_BYTES + over - head
                val blobs = List(4) { n -> garbage((rest / 4 + if (n < rest % 4) 1 else 0).toInt()) }
                val presented = listOf(leaf.der, intermediate.der) + blobs
                assertEquals(RevoktLimits.MAX_PRESENTED_BYTES + over, presented.sumOf { it.size.toLong() })
                val f = fixture("bytes", "", listOf(leaf), notFound(NoIssuerReason.NO_CANDIDATE))
                val d =
                    WalkerHarness.decide(
                        WalkerFixture("bytes", "", presented, f.snapshot, f.ok, f.walk),
                        null,
                        harness = false,
                    )
                if (cut) {
                    assertPath(d, "over") {
                        status(PathStatus.PATH_BUDGET_EXCEEDED).reason(PathReason.EXPLORATION_BUDGET)
                    }
                } else {
                    assertPath(d, "at the cap") {
                        status(PathStatus.FOUND)
                            .pathsFound(1)
                            .reported(*path.toTypedArray())
                            .keys(intermediate)
                            .candidatesDropped(4)
                    }
                }
            }
        }
    }

    @Test
    fun `the leaf's checks precede the MAX_PRESENTED cut`() {
        with(Honest()) {
            val presented = listOf(garbage(10)) + (junk(68) + intermediate).map { it.der }
            val f = fixture("cut", "", listOf(leaf), notFound(NoIssuerReason.NO_CANDIDATE))
            val d =
                WalkerHarness.decide(
                    WalkerFixture("cut", "", presented, f.snapshot, f.ok, f.walk),
                    null,
                    harness = false,
                )
            assertPath(d, "a leaf of 70 that is not DER") { status(PathStatus.NOT_DER).derClause(DerClause.HEADER) }
            // A leaf outside the keyability profile meets the cut as any leaf does (M2, B139: fixture (pu3)), its clause
            // kept, and one that is not strict DER is NOT_DER.
            val leaf5 = w.cert("L5", k5Name("leaf.example"), intermediate.subject, key = w.leafKey())
            val g = fixture("cut", "K5", listOf(leaf5) + junk(68) + intermediate, notFound(NoIssuerReason.NO_CANDIDATE))
            val (d5, calls5) = cutDecision(g, null)
            assertPath(d5, "K5 leaf of 70") {
                status(PathStatus.PATH_BUDGET_EXCEEDED)
                    .reason(PathReason.EXPLORATION_BUDGET)
                    .keyabilityClause(KeyabilityClause.NAME)
            }
            assertEquals(0, calls5, "K5 leaf of 70: no walk")
            val leaf6 =
                w.withValidity(K6_VALIDITY) {
                    w.cert("L6", w.name("leaf.example"), intermediate.subject, key = w.leafKey())
                }
            val g6 =
                fixture("cut", "K6", listOf(leaf6) + junk(68) + intermediate, notFound(NoIssuerReason.NO_CANDIDATE))
            val d6 = WalkerHarness.decide(g6, null, harness = false)
            assertEquals(PathStatus.NOT_DER, d6.path.status, "K6 leaf of 70")
            assertEquals(DerClause.TIME, d6.detail.derClause, "K6 leaf of 70")
        }
    }

    @Test
    fun `the walk's VerifierError findings ride on every walked exit`() {
        val f = WalkerFixturesS1ToAj.ae().single()
        val throwing = { _: SignatureVerifier ->
            object : SignatureVerifier {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = error("boom")

                override fun unsupportedOids(): Set<String> = emptySet()
            }
        }
        val d = WalkerHarness.decide(f, FakeFallback.fails(), verifier = throwing)
        assertEquals(PathStatus.NO_ISSUER, d.path.status)
        assertEquals(NoIssuerReason.ALL_CANDIDATES_INVALID, d.detail.walkerReason)
        val errors = d.findings.filterIsInstance<Finding.VerifierError>()
        assertEquals(listOf(SymOids.SIGNATURE), errors.map { it.oid })
        assertEquals(notUsed(FallbackReason.FAILED), d.findings.last())
    }

    @Test
    fun `an unparseable candidate is dropped and counted, and AlgorithmIdMismatch keeps the presented index`() {
        // Also the strict-DER skip with a clean alternative (#471): the mismatched copy of I is not strict DER, so the
        // walker skips it and the path runs through I.
        with(Honest()) {
            val outer = TestDer.seq(TestDer.oid("1.3.6.1.4.1.99999.91.99"))
            val mismatched = w.withOuterAlgorithm(intermediate, outer)
            val presented = listOf(leaf.der, garbage(40), mismatched.der, intermediate.der)
            val f = fixture("drop", "", listOf(leaf), notFound(NoIssuerReason.NO_CANDIDATE))
            val d = WalkerHarness.decide(WalkerFixture("drop", "", presented, f.snapshot, f.ok, f.walk), null)
            assertPath(d, "dropped") {
                status(PathStatus.FOUND)
                    .pathsFound(1)
                    .reported(leaf, intermediate, root)
                    .keys(intermediate)
                    .candidatesDropped(1)
            }
            assertEquals(listOf(mismatch(2)), d.findings)
        }
    }

    @Test
    fun `strict DER a second walk that finds only a strict-DER path is not NOT_DER`() {
        // A verifier that changes its answer between the walks: the leaf's first link is INVALID, then the real one, so
        // the first walk ends without a path and the second, run for the stray candidate, finds the honest one.
        with(Honest()) {
            val outer = TestDer.seq(TestDer.oid("1.3.6.1.4.1.99999.91.99"))
            val stray = w.withOuterAlgorithm(w.cert("S", w.name("Stray"), w.name("Stray issuer")), outer)
            val leafTbs = WalkerCerts.cert(leaf.der).tbs
            var asked = 0
            val flipping = { sym: SignatureVerifier ->
                object : SignatureVerifier {
                    override fun verify(
                        sigAlg: ByteArray,
                        spki: ByteArray,
                        message: ByteArray,
                        signature: ByteArray,
                    ): VerifyResult =
                        if (message.contentEquals(leafTbs) && asked++ == 0) {
                            VerifyResult.INVALID
                        } else {
                            sym.verify(sigAlg, spki, message, signature)
                        }

                    override fun unsupportedOids(): Set<String> = sym.unsupportedOids()
                }
            }
            val f = fixture("not-der", "flip", listOf(leaf, intermediate, stray), notFound(NoIssuerReason.NO_CANDIDATE))
            val d = WalkerHarness.decide(f, null, verifier = flipping)
            assertEquals(PathStatus.NO_ISSUER, d.path.status)
            assertEquals(2, asked, "the leaf's link was asked in each walk")
        }
    }

    @Test
    fun `strict DER an anchor that is not strict DER is skipped, and a path only to it is NOT_DER`() {
        // Anchors are held to the rule as webpki and mozilla::pkix hold them (B92): the store's own copy is skipped.
        with(Honest()) {
            val outer = TestDer.seq(TestDer.oid("1.3.6.1.4.1.99999.91.99"))
            val badRoot = w.withOuterAlgorithm(root, outer)
            val f = fixture("not-der", "anchor", listOf(leaf, intermediate), notFound(NoIssuerReason.UNANCHORED))
            val only =
                WalkerFixture("not-der", "anchor", f.presented, listOf(badRoot.der), f.ok, f.walk)
            val d = WalkerHarness.decide(only, null)
            assertPath(d, "anchor not strict DER") {
                status(PathStatus.NOT_DER).walkerReason(NoIssuerReason.UNANCHORED).derClause(DerClause.ALGORITHM)
            }
            // Beside the clean root, the clean one terminates the path.
            val both = WalkerFixture("not-der", "both", f.presented, listOf(badRoot.der, root.der), f.ok, f.walk)
            assertEquals(PathStatus.FOUND, WalkerHarness.decide(both, null).path.status)
        }
    }

    @Test
    fun `strict DER the only path through a certificate that is not strict DER is NOT_DER, however it was found`() {
        with(Honest()) {
            val outer = TestDer.seq(TestDer.oid("1.3.6.1.4.1.99999.91.99"))
            val mismatched = w.withOuterAlgorithm(intermediate, outer)
            val f = fixture("not-der", "", listOf(leaf), notFound(NoIssuerReason.NO_CANDIDATE))
            val only = WalkerFixture("not-der", "", listOf(leaf.der, mismatched.der), f.snapshot, f.ok, f.walk)
            // The walker skips the copy (NO_CANDIDATE at the leaf); the second walk finds the path through it.
            val walked = WalkerHarness.decide(only, null)
            assertPath(walked, "second walk") {
                status(PathStatus.NOT_DER).walkerReason(NoIssuerReason.NO_CANDIDATE).derClause(DerClause.ALGORITHM)
            }
            assertEquals(listOf(mismatch(1), notUsed(FallbackReason.DISABLED)), walked.findings)
            // A fallback path through it is not used, and is the path that remains.
            val fallback = FakeFallback.finds(leaf, mismatched, root)
            val viaFallback = WalkerHarness.decide(only, fallback)
            assertEquals(1, fallback.calls)
            assertPath(viaFallback, "fallback path") {
                status(PathStatus.NOT_DER).walkerReason(NoIssuerReason.NO_CANDIDATE).derClause(DerClause.ALGORITHM)
            }
            assertEquals(listOf(mismatch(1), notUsed(FallbackReason.FAILED)), viaFallback.findings)
            // A clean walk path still wins over a fallback path that is not strict DER.
            val clean = WalkerFixture("not-der", "clean", listOf(leaf.der, intermediate.der), f.snapshot, f.ok, f.walk)
            assertEquals(
                PathStatus.FOUND,
                WalkerHarness.decide(clean, FakeFallback.finds(leaf, mismatched, root)).path.status,
            )
            // No path at all stays NO_ISSUER.
            val none = WalkerFixture("not-der", "none", listOf(leaf.der), f.snapshot, f.ok, f.walk)
            assertEquals(PathStatus.NO_ISSUER, WalkerHarness.decide(none, null).path.status)
            // A candidate that is not strict DER and verifies nothing: both walks end without a path, NO_ISSUER.
            val stray = w.withOuterAlgorithm(w.cert("S", intermediate.subject, w.name("Stray issuer")), outer)
            val strayOnly = WalkerFixture("not-der", "stray", listOf(leaf.der, stray.der), f.snapshot, f.ok, f.walk)
            assertEquals(PathStatus.NO_ISSUER, WalkerHarness.decide(strayOnly, null).path.status)
            // A second walk that spends its budget fails closed: related junk that is not strict DER, which the first
            // walk skips without charging it.
            val junk =
                List(RevoktLimits.MAX_EXPLORED + 4) { n ->
                    w.withOuterAlgorithm(w.cert("J$n", intermediate.subject, w.name("Junk issuer $n")), outer)
                }
            val stuffed =
                WalkerFixture("not-der", "spent", listOf(leaf.der) + junk.map { it.der }, f.snapshot, f.ok, f.walk)
            val spent = WalkerHarness.decide(stuffed, null)
            assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, spent.path.status)
            assertEquals(PathReason.EXPLORATION_BUDGET, spent.path.reason)
            assertEquals(WalkStats(0, 0), spent.detail.walkStats, "the first walk skipped every candidate")
        }
    }

    @Test
    fun `an unkeyable leaf whose only link is an unsupported algorithm is PARSE_FAILED, no outcome depending on it`() {
        // A keyable leaf here is NO_ISSUER(UNSUPPORTED_ALGORITHM) with outcomeDepended = true; an unkeyable one is
        // PARSE_FAILED(PRODUCER_UNKEYABLE) (B139), which the unsupported OID did not decide.
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val i = w.cert("I", w.name("Intermediate"), root.subject, signer = root.key)
        // K8: a subjectAltName holding only a URI.
        val uri = WalkerRowsAs.san(TestDer.tlv(0x86, TestDer.ascii("https://leaf.example/")))
        val leaf =
            w.cert(
                "L",
                w.name("leaf.example"),
                i.subject,
                w.leafKey(),
                i.key,
                SymOids.UNSUPPORTED_SIGNATURE,
                listOf(uri),
            )
        assertEquals(KeyabilityClause.EXTENSION, WalkerCerts.cert(leaf.der).keyabilityClause)
        val f =
            w.fixture(
                "pu2",
                "unsupported",
                listOf(leaf, i),
                listOf(root),
                notFound(NoIssuerReason.ALL_CANDIDATES_INVALID),
            )
        val d = WalkerHarness.decide(f, null)
        assertPath(d, "unkeyable, unsupported") {
            status(PathStatus.PARSE_FAILED)
                .parseReason(ParseReason.PRODUCER_UNKEYABLE)
                .keyabilityClause(KeyabilityClause.EXTENSION)
                .walkerReason(NoIssuerReason.ALL_CANDIDATES_INVALID)
        }
        assertEquals(listOf(unsupported(depended = false), notUsed(FallbackReason.DISABLED)), d.findings)
    }
}
