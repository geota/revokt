// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.PathReason
import dev.revokt.RevoktTestingApi
import dev.revokt.testing.WalkColumn.Companion.budget
import dev.revokt.testing.WalkColumn.Companion.found
import dev.revokt.testing.WalkColumn.Companion.notFound

/**
 * Rows (at) to (aw), M2's preload (spec §7.4 "The walk", §5.1 decision steps 5 and 6): at every depth the preload
 * certificates are candidates after the anchors and the presented certificates, related, deduplicated, checked and
 * charged as every candidate is. A preload certificate whose link verifies is continued from; when its search ends with
 * no anchor the path to it is recorded, the first recorded only (B143), and when the walk reaches no anchor that path
 * is the walk's `Found`, terminal `PRELOAD` (a path whose last certificate is not in the snapshot). An `ANCHOR` path or
 * the spent budget drops it. The decision columns beyond
 * [RecordedFixture.pathStatus] (the fallback's part, `anchorSha256`, the trust-manager bindings) are revokt-engine's.
 */
@RevoktTestingApi
public object WalkerRowsAtToAw {
    /** (at) A preload issuer completes the path to a snapshot root; an exact-byte duplicate is one candidate. */
    public fun at(): List<RecordedFixture> {
        val h = Honest()
        // L/I (the preload issuer), I/R.
        val honest = found(h.path).copy(verifications = 2, candidatesExplored = 2)
        val rows =
            listOf(
                h.fixture("at", "issuer only in the preload", listOf(h.leaf), honest, preload = listOf(h.intermediate)),
                h.fixture(
                    "at",
                    "the same with an empty preload",
                    listOf(h.leaf),
                    notFound(PathReason.NO_CANDIDATE).copy(verifications = 0, candidatesExplored = 0),
                ),
                h.fixture(
                    "at",
                    "issuer also presented: found through the presented copy, the preload's never explored",
                    listOf(h.leaf, h.intermediate),
                    honest,
                    preload = listOf(h.intermediate),
                ),
                h.fixture(
                    "at",
                    "a preload copy of the root is the anchor",
                    listOf(h.leaf),
                    honest,
                    preload = listOf(h.intermediate, h.root),
                ),
            )
        return rows + rootCopyExploredOnce()
    }

    /**
     * (at) A preload certificate equal to the root's bytes is explored once, as the anchor: I, named under the root but
     * signed by another key, verifies the leaf, the anchor fails I's link, and the preload's copy of the root is no
     * second candidate, so the walk ends with I's `PRELOAD` path after two explorations.
     */
    private fun rootCopyExploredOnce(): RecordedFixture {
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val i = w.cert("I", w.name("Intermediate"), root.subject, signer = w.key())
        val leaf = w.cert("L", w.name("leaf.example"), i.subject, signer = i.key, key = w.leafKey())
        return w.fixture(
            "at",
            "a preload copy of the root is explored once, as the anchor that fails",
            presented = listOf(leaf),
            snapshot = listOf(root),
            // L/I, then I/R invalid; the preload's R is the anchor's bytes, not another candidate.
            walk = found(listOf(leaf, i)).copy(verifications = 2, candidatesExplored = 2),
            preload = listOf(i, root),
        )
    }

    /**
     * (au) The leaf's issuer I only in the preload, I issued by a root in neither the snapshot nor the preload: the
     * walk's one path is leaf → I, terminal `PRELOAD`, keyed by I. A presented copy of I has the preload's bytes, so it
     * ends the same path (§5.1 invariant: found in the preload by Mozilla's bytes). Of nested preload certificates, I and
     * its preloaded issuer I2, the path to I2 is recorded first, since I2's search ends first (B143).
     */
    public fun au(): List<RecordedFixture> = preloadIssuer() + nested()

    private fun preloadIssuer(): List<RecordedFixture> {
        val w = FixtureWorld()
        val unknown = w.root("U", "Unknown Root")
        val other = w.root("R2", "Other Root")
        val i = w.cert("I", w.name("Intermediate"), unknown.subject, signer = unknown.key)
        val leaf = w.cert("L", w.name("leaf.example"), i.subject, signer = i.key, key = w.leafKey())
        val walk = found(listOf(leaf, i)).copy(verifications = 1, candidatesExplored = 1)
        return listOf(
            w.fixture("au", "issuer only in the preload", listOf(leaf), listOf(other), walk, preload = listOf(i)),
            w.fixture("au", "issuer also presented", listOf(leaf, i), listOf(other), walk, preload = listOf(i)),
        )
    }

    private fun nested(): RecordedFixture {
        val w = FixtureWorld()
        val unknown = w.root("U", "Unknown Root")
        val other = w.root("R2", "Other Root")
        val upper = w.cert("I2", w.name("Upper CA"), unknown.subject, signer = unknown.key)
        val i = w.cert("I", w.name("Intermediate"), upper.subject, signer = upper.key)
        val leaf = w.cert("L", w.name("leaf.example"), i.subject, signer = i.key, key = w.leafKey())
        return w.fixture(
            "au",
            "nested preload issuers: the path to the one nearest the root",
            presented = listOf(leaf),
            snapshot = listOf(other),
            walk = found(listOf(leaf, i, upper)).copy(verifications = 2, candidatesExplored = 2),
            preload = listOf(i, upper),
        )
    }

    /**
     * (av) A recorded `PRELOAD` path dropped for an `ANCHOR` one: the leaf's issuer name is carried by a presented I_a,
     * whose issuer is only the preload certificate P under an unknown root, and by the preload I_b under snapshot root
     * R. leaf → I_a → P is recorded, then leaf → I_b → R is found and reported alone.
     */
    public fun av(): List<RecordedFixture> {
        val w = FixtureWorld()
        val unknown = w.root("U", "Unknown Root")
        val root = w.root("R", "Root")
        val p = w.cert("P", w.name("Preload CA"), unknown.subject, signer = unknown.key)
        val ia = w.cert("Ia", w.name("Intermediate"), p.subject, signer = p.key)
        val ib = w.cert("Ib", w.name("Intermediate"), root.subject, signer = root.key)
        val leaf = w.cert("L", w.name("leaf.example"), ia.subject, signer = ia.key, key = w.leafKey())
        w.verifies(leaf, ib.key)
        return listOf(
            w.fixture(
                "av",
                "",
                presented = listOf(leaf, ia),
                snapshot = listOf(root),
                // L/Ia, Ia/P (recorded), L/Ib, Ib/R.
                walk = found(listOf(leaf, ib, root)).copy(verifications = 4, candidatesExplored = 4),
                preload = listOf(p, ib),
            ),
        )
    }

    /** (aw) Preload candidates come last and are charged to the one budget; a spent budget drops a recorded path. */
    public fun aw(): List<RecordedFixture> = listOf(anchorsFirst()) + twoPreloadIssuers()

    /** 256 snapshot anchors named like the leaf's issuer are explored first; the preload I under R never is. */
    private fun anchorsFirst(): RecordedFixture {
        val h = Honest()
        val w = h.w
        val crowd = List(FixtureLimits.MAX_EXPLORED) { w.cert("A$it", h.intermediate.subject, w.name("Crowd $it")) }
        return h.fixture(
            "aw",
            "${FixtureLimits.MAX_EXPLORED} anchors named like the leaf's issuer ahead of a preload issuer",
            listOf(h.leaf),
            budget().copy(verifications = FixtureLimits.MAX_EXPLORED, candidatesExplored = FixtureLimits.MAX_EXPLORED),
            snapshot = crowd + h.root,
            preload = listOf(h.intermediate),
        )
    }

    /**
     * Two preload certificates named like the leaf's issuer, both verifying it: P1 under an unknown root, first in the
     * preload's order (by bytes hash), is a dead end and recorded as a `PRELOAD` path; then P2, whose issuer's name 256
     * snapshot anchors carry, spends the budget, which drops it. Without those anchors the first recorded path, P1's,
     * is the walk's one path.
     */
    private fun twoPreloadIssuers(): List<RecordedFixture> {
        val w = FixtureWorld()
        val unknown = w.root("U", "Unknown Root")
        val issuer = w.name("Intermediate")
        val crowded = w.name("Crowded")
        val p2 = w.cert("P2", issuer, crowded, signer = w.key())
        // P1 must come first among the related preload certificates, which are ordered by bytes hash: a fresh serial
        // gives new bytes until it does.
        val p1 =
            generateSequence { w.cert("P1", issuer, unknown.subject, signer = unknown.key) }
                .first { it.bytesHashHex < p2.bytesHashHex }
        val leaf = w.cert("L", w.name("leaf.example"), issuer, signer = p1.key, key = w.leafKey())
        w.verifies(leaf, p2.key)
        val crowd = List(FixtureLimits.MAX_EXPLORED) { w.cert("A$it", crowded, w.name("Crowd $it")) }
        val other = w.root("R2", "Other Root")
        return listOf(
            w.fixture(
                "aw",
                "a recorded PRELOAD path, then a preload issuer whose issuer's name ${crowd.size} anchors carry",
                presented = listOf(leaf),
                snapshot = crowd,
                // L/P1 (recorded), L/P2, then 254 anchors under P2.
                walk =
                    budget().copy(
                        verifications = FixtureLimits.MAX_EXPLORED,
                        candidatesExplored = FixtureLimits.MAX_EXPLORED,
                    ),
                preload = listOf(p1, p2),
            ),
            w.fixture(
                "aw",
                "the same without the anchors: the first PRELOAD path recorded, P1's",
                presented = listOf(leaf),
                snapshot = listOf(other),
                walk = found(listOf(leaf, p1)).copy(verifications = 2, candidatesExplored = 2),
                preload = listOf(p2, p1),
            ),
        )
    }
}
