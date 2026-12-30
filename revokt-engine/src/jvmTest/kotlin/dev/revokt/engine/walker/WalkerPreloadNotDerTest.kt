// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.walker

import dev.revokt.Dataset
import dev.revokt.FallbackReason
import dev.revokt.Finding
import dev.revokt.PathBuilderFallback
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.EPOCH
import dev.revokt.engine.evaluate.Run
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.generation
import dev.revokt.engine.evaluate.served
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
import kotlin.test.assertTrue

/**
 * Walker fixture (au)'s preload-only walk under §5.1 step 6's strict-DER rule (#566, B171): after a walk whose only
 * path is `PRELOAD` and whose fallback found none, an `ANCHOR` path through a certificate that is not strict DER makes
 * the decision `NOT_DER`, and a search for one that spends its budget `PATH_BUDGET_EXCEEDED`. The chain is leaf → X → Y → R, X only in the preload, Y presented, R in the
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
            if (presentedY == y) {
                ExpectedWalk.found(listOf(leaf, x, y, root))
            } else {
                ExpectedWalk.found(listOf(leaf, x)).copy(terminal = TerminalKind.PRELOAD)
            },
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
            mapOf(
                Dataset.CRLITE to generation().served(),
                Dataset.ONECRL to generation().copy(pathEvidence = evidence),
            ),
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
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(verdict(f, yListed())).rejectingRule)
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
        assertEquals(Rule.NOT_DER, assertIs<Verdict.Rejected>(verdict(f, yListed())).rejectingRule)
        assertEquals(Rule.NOT_DER, assertIs<Verdict.Rejected>(verdict(f, snapshot())).rejectingRule)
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
                ExpectedWalk.found(listOf(leaf, x)).copy(terminal = TerminalKind.PRELOAD),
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
                ExpectedWalk.found(listOf(leaf2, x2, p)).copy(terminal = TerminalKind.PRELOAD),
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
                ExpectedWalk.found(listOf(leaf2, x2, p)).copy(terminal = TerminalKind.PRELOAD),
                preload = listOf(p.der),
            )
        assertEquals(TerminalKind.PRELOAD, assertIs<Walk.Found>(WalkerHarness.walk(f)).path.terminal)
        val d = WalkerHarness.decide(f, null)
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, d.path.status)
        assertEquals(PathReason.EXPLORATION_BUDGET, d.path.reason)
        assertEquals(emptyList(), d.issuerKeys)
    }

    /**
     * [leaf3] and [presented] under [anchor], [preloaded] only in the preload, decided at the production entry (step 3's
     * `MAX_PRESENTED` cut applies) and evaluated under `DEFAULT`; [path] is the strict walk's `PRELOAD` path.
     */
    @Suppress("LongParameterList") // The fixture's columns.
    private fun production(
        label: String,
        anchor: FixtureCert,
        preloaded: FixtureCert,
        leaf3: FixtureCert,
        presented: List<FixtureCert> = emptyList(),
        fallback: PathBuilderFallback? = null,
        path: List<FixtureCert> = listOf(leaf3, preloaded),
    ): Pair<PathDecision, Verdict> {
        val f =
            WalkerFixture(
                "au",
                label,
                (listOf(leaf3) + presented).map { it.der },
                listOf(anchor.der),
                w.ok,
                ExpectedWalk.found(path).copy(terminal = TerminalKind.PRELOAD),
                preload = listOf(preloaded.der),
            )
        val decide = { _: Long -> WalkerHarness.decide(f, fallback, harness = false) }
        return decide(0) to Run(f.presented, snapshot = snapshot(), decide = decide).evaluate().verdict
    }

    @Test
    fun `walker (au) a fallback path through a certificate not strict DER alone makes a PRELOAD walk NOT_DER`() {
        // Nothing presented but the leaf, and nothing in the index that is not strict DER: the second walk cannot run,
        // so only the fallback's path, leaf → X → Y' → R, which decide sets aside, can give NOT_DER.
        val fallback = FakeFallback.finds(leaf, x, reEncoded, root)
        val (d, v) = production("fallback not strict", root, x, leaf, fallback = fallback)
        assertEquals(PathStatus.NOT_DER, d.path.status)
        assertEquals(derViolation(reEncoded.der), d.detail.derClause)
        assertEquals(false, d.detail.usedFallback)
        assertEquals(emptyList(), d.detail.reportedPathSha256s)
        assertEquals(
            listOf(FallbackReason.FAILED),
            d.findings.filterIsInstance<Finding.FallbackNotUsed>().map { it.reason },
        )
        assertEquals(Rule.NOT_DER, assertIs<Verdict.Rejected>(v).rejectingRule)
        // The same fallback returning the strict path is used instead.
        val (used, _) = production("fallback strict", root, x, leaf, fallback = FakeFallback.finds(leaf, x, y, root))
        assertEquals(PathStatus.FOUND, used.path.status)
        assertEquals(true, used.detail.usedFallback)
    }

    @Test
    fun `walker (au) an anchor not strict DER above a PRELOAD-only walk makes it NOT_DER at the production entry`() {
        // Every presented certificate is strict DER; the index's anchor is not, so the second walk runs on its account.
        val anchor = w.root("R3", "Root 3")
        val notStrictAnchor = w.withOuterAlgorithm(anchor, TestDer.seq(TestDer.oid("1.2.840.113549.1.1.11")))
        val x3 = w.cert("X3", w.name("X3"), anchor.subject, signer = anchor.key)
        val leaf3 = w.cert("L3", w.name("leaf3.example"), x3.subject, w.leafKey(), x3.key)
        assertNotNull(derViolation(notStrictAnchor.der), "the anchor is not strict DER")
        val (d, v) = production("anchor not strict", notStrictAnchor, x3, leaf3)
        assertEquals(PathStatus.NOT_DER, d.path.status)
        assertEquals(emptyList(), d.detail.reportedPathSha256s)
        assertEquals(Rule.NOT_DER, assertIs<Verdict.Rejected>(v).rejectingRule)
    }

    @Test
    fun `walker (au) a spent second walk after a PRELOAD-only walk fails closed within MAX_PRESENTED`() {
        // Six cross-signing certificates named like X4 that are not strict DER, each verifying the leaf: the strict walk
        // skips them uncharged and records leaf → X4 → P4; the second walk's orderings of them spend MAX_EXPLORED.
        val p4 = w.cert("P4", w.name("P4"), w.name("Gone 4"))
        val x4 = w.cert("X4", w.name("X4"), p4.subject, signer = p4.key)
        val leaf4 = w.cert("L4", w.name("leaf4.example"), x4.subject, w.leafKey(), x4.key)
        val keys = List(6) { w.key() }
        val ring = keys.mapIndexed { i, k -> w.cert("K$i", x4.subject, x4.subject, key = k) }
        for (c in ring) {
            w.verifies(leaf4, c.key)
            for (k in keys) if (k != c.key) w.verifies(c, k)
        }
        val outer = TestDer.seq(TestDer.oid("1.2.840.113549.1.1.11"))
        val junk = ring.map { w.withOuterAlgorithm(it, outer) }
        val (d, v) = production("second walk spent", root, p4, leaf4, junk + x4, path = listOf(leaf4, x4, p4))
        assertTrue(1 + junk.size + 1 <= RevoktLimits.MAX_PRESENTED)
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, d.path.status)
        assertEquals(PathReason.EXPLORATION_BUDGET, d.path.reason)
        assertEquals(emptyList(), d.detail.reportedPathSha256s)
        assertEquals(emptyList(), d.issuerKeys)
        assertEquals(Rule.PATH_BUDGET_EXCEEDED, assertIs<Verdict.Rejected>(v).rejectingRule)
    }
}
