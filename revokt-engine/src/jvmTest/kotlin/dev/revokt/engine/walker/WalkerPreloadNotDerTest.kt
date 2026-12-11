// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.walker

import dev.revokt.Dataset
import dev.revokt.FallbackReason
import dev.revokt.Finding
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.EPOCH
import dev.revokt.engine.evaluate.Run
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.generation
import dev.revokt.engine.evaluate.snapshot
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureWorld
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull

/**
 * Walker fixture (au)'s preload-only walk under §5.1 step 6's strict-DER rule (#566): for that rule a walk whose only
 * path is `PRELOAD` is pathless, as it is for the fallback, so a path through a presented certificate that is not strict
 * DER makes the decision `NOT_DER`. The chain is leaf → X → Y → R, X only in the preload, Y presented, R in the
 * snapshot. Re-encoding Y's unsigned envelope (its outer `signatureAlgorithm`, which the signature does not cover) makes
 * the strict walk skip it and record only leaf → X; before #566 that `PRELOAD` path was reported, which hid a OneCRL hit
 * on Y or R behind a clean shorter path.
 */
class WalkerPreloadNotDerTest {
    private val w = FixtureWorld()
    private val root = w.root("R", "Root")
    private val y = w.cert("Y", w.name("Y"), root.subject, signer = root.key)
    private val x = w.cert("X", w.name("X"), y.subject, signer = y.key)
    private val leaf = w.cert("L", w.name("leaf.example"), x.subject, w.leafKey(), x.key)

    /** Y with another outer `signatureAlgorithm`: the same TBS and link, and not strict DER (§9.2). */
    private val reEncoded: FixtureCert = w.withOuterAlgorithm(y, TestDer.seq(TestDer.oid("1.2.840.113549.1.1.11")))

    private fun fixture(presentedY: FixtureCert): WalkerFixture =
        WalkerFixture(
            "au",
            "Y ${presentedY.label}",
            listOf(leaf.der, presentedY.der),
            listOf(root.der),
            w.ok,
            ExpectedWalk.found(listOf(leaf, x, y, root)),
            preload = listOf(x.der),
        )

    /** A snapshot whose OneCRL generation lists Y by issuer and serial, as a record does, so its re-encoded copy too. */
    private fun yListed(): GenerationSnapshot {
        val parsed = WalkerCerts.parse(y.der)
        val id = parsed.rawIssuer().toByteString() to parsed.rawSerial().toByteString()
        val evidence =
            PathEvidence { path, i ->
                val c = path[i]
                if (c != null &&
                    (c.issuerRaw.toByteString() to c.serial.toByteString()) == id
                ) {
                    listOf("y")
                } else {
                    emptyList()
                }
            }
        return GenerationSnapshot(
            EPOCH,
            mapOf(Dataset.CRLITE to generation(), Dataset.ONECRL to generation().copy(pathEvidence = evidence)),
            StubEngine.COVERAGE_END,
        )
    }

    private fun verdict(
        f: WalkerFixture,
        generations: GenerationSnapshot,
    ): Verdict = Run(f.presented, snapshot = generations) { WalkerHarness.decide(f, null) }.evaluate().verdict

    @Test
    fun `walker (au) the honest chain through a preloaded X is found to R and accepted with nothing listed`() {
        val f = fixture(y)
        val d = WalkerHarness.decide(f, null)
        assertEquals(PathStatus.FOUND, d.path.status)
        assertEquals(TerminalKind.ANCHOR, d.detail.terminalKind)
        assertEquals(listOf(leaf, x, y, root).map { it.bytesHash }, d.detail.reportedPathSha256s)
        assertIs<Verdict.Accepted>(verdict(f, snapshot()))
        // Y listed: the one path is rejected.
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(verdict(f, yListed())).rule)
    }

    @Test
    fun `walker (au) a re-encoded Y leaves a PRELOAD-only walk, decided NOT_DER, whatever is listed`() {
        val f = fixture(reEncoded)
        val walk = assertIs<Walk.Found>(WalkerHarness.walk(f))
        assertEquals(TerminalKind.PRELOAD, walk.path.terminal, "the strict walk skips Y' and records leaf → X")
        for (fallback in listOf(null, FakeFallback.fails())) {
            val d = WalkerHarness.decide(f, fallback)
            assertEquals(PathStatus.NOT_DER, d.path.status, "fallback $fallback")
            assertNotNull(d.detail.derClause)
            assertEquals(emptyList(), d.issuerKeys, "no key, as for NOT_DER after a walk NotFound")
            val reason = if (fallback == null) FallbackReason.DISABLED else FallbackReason.FAILED
            assertEquals(listOf(reason), d.findings.filterIsInstance<Finding.FallbackNotUsed>().map { it.reason })
        }
        // The attack the rule closes: with Y listed, the mutated chain is rejected as the honest one is, never accepted.
        assertEquals(Rule.NOT_DER, assertIs<Verdict.Rejected>(verdict(f, yListed())).rule)
        assertEquals(Rule.NOT_DER, assertIs<Verdict.Rejected>(verdict(f, snapshot())).rule)
    }

    @Test
    fun `walker (au) a PRELOAD-only walk with no path through a certificate that is not strict DER stays FOUND`() {
        // Y' presented but X's issuer elsewhere: the second walk finds only leaf → X, so the PRELOAD path stands.
        val other = w.cert("Z", w.name("Z"), w.name("Gone"))
        val f =
            WalkerFixture(
                "au",
                "unrelated not strict DER",
                listOf(leaf.der, w.withOuterAlgorithm(other, TestDer.seq(TestDer.oid("1.2.840.113549.1.1.11"))).der),
                listOf(root.der),
                w.ok,
                ExpectedWalk.found(listOf(leaf, x)),
                preload = listOf(x.der),
            )
        val d = WalkerHarness.decide(f, null)
        assertEquals(PathStatus.FOUND, d.path.status)
        assertEquals(TerminalKind.PRELOAD, d.detail.terminalKind)
        assertEquals(listOf(x.keyHash), d.issuerKeys)
    }

    @Test
    fun `walker (au) a re-encoded copy beside an issuer on a PRELOAD-only chain leaves its PRELOAD path standing`() {
        // leaf → X2 → P, P only in the preload under an unknown root, a re-encoded X2' presented ahead of X2: the only
        // path through a certificate that is not strict DER ends at P too, so it does not beat the strict PRELOAD path.
        // An unsigned copy beside the chain must not turn its accept into a reject (P3).
        val p = w.cert("P", w.name("P"), w.name("Gone"))
        val x2 = w.cert("X2", w.name("X2"), p.subject, signer = p.key)
        val leaf2 = w.cert("L2", w.name("leaf2.example"), x2.subject, w.leafKey(), x2.key)
        val copy = w.withOuterAlgorithm(x2, TestDer.seq(TestDer.oid("1.2.840.113549.1.1.11")))
        val f =
            WalkerFixture(
                "au",
                "copy beside",
                listOf(leaf2.der, copy.der, x2.der),
                listOf(root.der),
                w.ok,
                ExpectedWalk.found(listOf(leaf2, x2, p)),
                preload = listOf(p.der),
            )
        val d = WalkerHarness.decide(f, null)
        assertEquals(PathStatus.FOUND, d.path.status)
        assertEquals(TerminalKind.PRELOAD, d.detail.terminalKind)
        assertEquals(listOf(leaf2, x2, p).map { it.bytesHash }, d.detail.reportedPathSha256s)
        assertIs<Verdict.Accepted>(verdict(f, snapshot()))
    }

    @Test
    fun `walker (au) a second walk that spends its budget after a PRELOAD-only walk fails closed`() {
        // 300 related certificates that are not strict DER ahead of X2: the strict walk skips them uncharged and records
        // leaf → X2 → P; the second walk explores them and spends MAX_EXPLORED, so whether an ANCHOR path through one
        // exists is unknown, PATH_BUDGET_EXCEEDED as after a walk NotFound.
        val p = w.cert("P", w.name("P"), w.name("Gone"))
        val x2 = w.cert("X2", w.name("X2"), p.subject, signer = p.key)
        val leaf2 = w.cert("L2", w.name("leaf2.example"), x2.subject, w.leafKey(), x2.key)
        val outer = TestDer.seq(TestDer.oid("1.2.840.113549.1.1.11"))
        val junk = List(300) { w.withOuterAlgorithm(w.cert("J$it", x2.subject, w.name("Junk $it")), outer) }
        val f =
            WalkerFixture(
                "au",
                "second walk spent",
                listOf(leaf2.der) + junk.map { it.der } + x2.der,
                listOf(root.der),
                w.ok,
                ExpectedWalk.found(listOf(leaf2, x2, p)),
                preload = listOf(p.der),
            )
        assertEquals(TerminalKind.PRELOAD, assertIs<Walk.Found>(WalkerHarness.walk(f)).path.terminal)
        val d = WalkerHarness.decide(f, null)
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, d.path.status)
        assertEquals(PathReason.EXPLORATION_BUDGET, d.path.reason)
        assertEquals(emptyList(), d.issuerKeys)
    }
}
