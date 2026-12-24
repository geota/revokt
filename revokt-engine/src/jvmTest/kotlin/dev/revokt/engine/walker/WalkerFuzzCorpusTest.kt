// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.PathStatus
import dev.revokt.TerminalKind
import dev.revokt.WalkStats
import dev.revokt.engine.walker.WalkerFuzzInput.ThrowKind
import dev.revokt.testing.AlgMismatch
import dev.revokt.testing.CrossCertToNonAnchor
import dev.revokt.testing.DepthPad
import dev.revokt.testing.DropIntermediate
import dev.revokt.testing.Duplicate
import dev.revokt.testing.EndEntityIssuer
import dev.revokt.testing.Loop
import dev.revokt.testing.Mutation
import dev.revokt.testing.NameEncoding
import dev.revokt.testing.Permute
import dev.revokt.testing.Preload
import dev.revokt.testing.ReEncode
import dev.revokt.testing.Recover
import dev.revokt.testing.SameKeyDecoy
import dev.revokt.testing.SelfSignedNonAnchor
import dev.revokt.testing.Stuff
import dev.revokt.testing.UnsupportedOwnSig
import okio.ByteString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The committed `WalkerFuzzTestInputs/` (spec §9.1, #144): each file is the encoding of the input [CORPUS] names, so a
 * change to [WalkerFuzzInput]'s layout cannot silently turn the regression corpus into other worlds. The inputs are
 * one per §9.1 review round (rounds 1–4, and round 5's preload and listed parts), one per #134 finding a mutation can reach (F1, F2 and F6; F3 is moot after
 * #226, and F4 and F5 cannot be reached by a mutation), one per #144 spec correction (A1–A3), and the honest, throw
 * and dead-end shapes the properties name.
 */
class WalkerFuzzCorpusTest {
    @Test
    fun `walker fuzz corpus every committed input decodes to the input it is named for`() {
        val dir = checkNotNull(javaClass.getResource("WalkerFuzzTestInputs")) { "no WalkerFuzzTestInputs" }
        val files =
            java.io
                .File(dir.toURI())
                .listFiles()
                .orEmpty()
                .filter { it.isFile }
                .associateBy { it.name }
        assertEquals(CORPUS.keys.sorted(), files.keys.sorted(), "the committed inputs are exactly CORPUS")
        for ((name, input) in CORPUS) {
            val bytes = files.getValue(name).readBytes()
            assertContentEquals(input.encode(), bytes, name)
            assertEquals(input.toString(), WalkerFuzzInput.decode(bytes).toString(), name)
        }
    }

    @Test
    fun `walker fuzz corpus the issue566 inputs are decided NOT_DER`() {
        // Unlisted, P3 alone would let them pass accepted too, so the outcome is pinned here; listed, P3 fails without #566.
        val names =
            listOf(
                "issue566-reencode-above-preload",
                "issue566-reencode-above-preload-deep",
            ).flatMap { listOf(it, "$it-listed") } + "issue566-reencode-listed-on-preload-path"
        for (name in names) {
            assertEquals(PathStatus.NOT_DER, WalkerFuzzRun(CORPUS.getValue(name)).status(), name)
        }
    }

    @Test
    fun `walker fuzz corpus the b177 inputs are decided NOT_DER`() {
        for (name in listOf("b177-reencode-hides-listed", "b177-reencode-hides-two-listed")) {
            assertEquals(PathStatus.NOT_DER, WalkerFuzzRun(CORPUS.getValue(name)).status(), name)
        }
    }

    @Test
    fun `walker fuzz corpus a second walk that spends its budget is PATH_BUDGET_EXCEEDED`() {
        for (name in listOf("issue566-second-walk-spent", "issue566-second-walk-spent-anchor-throws")) {
            assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, WalkerFuzzRun(CORPUS.getValue(name)).status(), name)
        }
    }

    @Test
    fun `walker fuzz P3 bridges only over the exit step 6 must take`() {
        fun found(terminal: TerminalKind) =
            Walk.Found(WalkPath(emptyList(), terminal), ByteString.EMPTY, emptySet(), emptyList(), WalkStats(0, 0))
        val anchored = found(TerminalKind.ANCHOR)
        val preload = found(TerminalKind.PRELOAD)
        val spent = Walk.Budget(emptySet(), emptyList(), WalkStats(0, 0))
        assertTrue(stepSixExit(PathStatus.NOT_DER, anchored) { true })
        assertTrue(stepSixExit(PathStatus.PATH_BUDGET_EXCEEDED, spent) { false })
        // A decision that is wrong for its second walk is no bridge, so P3 still compares the verdicts.
        assertFalse(stepSixExit(PathStatus.NOT_DER, preload) { true })
        assertFalse(stepSixExit(PathStatus.NOT_DER, anchored) { false })
        assertFalse(stepSixExit(PathStatus.NOT_DER, spent) { true })
        assertFalse(stepSixExit(PathStatus.PATH_BUDGET_EXCEEDED, anchored) { true })
        assertFalse(stepSixExit(PathStatus.FOUND, anchored) { true })
    }

    @Test
    fun `walker fuzz corpus the round-5 listed inputs reach what they are named for`() {
        fun outcome(name: String): WalkerFuzzRun.Outcome = WalkerFuzzRun(CORPUS.getValue(name)).check()
        val clean = outcome("round5-listed-clean-alternative")
        assertEquals(RewalkEnd.COMPLETE, clean.rewalkEnd, "the re-walk ran")
        assertFalse(clean.onecrl, "and found the clean alternative")
        assertTrue(clean.pathsFound >= 2)
        assertEquals(RewalkEnd.BUDGET, outcome("round5-listed-rewalk-budget").rewalkEnd)
        assertEquals(WalkerFuzzRun.P3.LEAF_CERTIFIED, outcome("round5-listed-certified-recover").p3)
        assertEquals(WalkerFuzzRun.P3.LISTED_CERTIFIED, outcome("round5-listed-certified-deeper").p3)
        assertEquals(WalkerFuzzRun.P3.BRIDGED, outcome("issue566-certified-bridge").p3)
        assertEquals(WalkerFuzzRun.P3.CHECKED, outcome("issue566-certified-no-bridge").p3)
        assertEquals(WalkerFuzzRun.P3.NOT_DER_BRIDGED, outcome("issue566-certified-not-der").p3)
        // Negative controls: the exemption needs both a listing and a certified recovery.
        assertEquals(
            WalkerFuzzRun.P3.CHECKED,
            outcome("round5-listed-rewalk-budget").p3,
            "listed, no certified recovery",
        )
        assertEquals(
            WalkerFuzzRun.P3.CHECKED,
            outcome("round4-certified-recover-stuff").p3,
            "certified, nothing listed",
        )
    }

    internal companion object {
        @Suppress("LongParameterList") // one parameter per field of the encoded input
        private fun input(
            seed: Long,
            depth: Int,
            anchors: Int,
            vararg mutations: Mutation,
            revoked: Boolean = true,
            throwKind: ThrowKind = ThrowKind.NONE,
            throwSelector: Int = 0,
            permuteSeed: Long = 0,
            listed: Int = 0,
        ) = WalkerFuzzInput(
            revoked,
            throwKind,
            seed,
            depth,
            anchors,
            throwSelector,
            permuteSeed,
            mutations.toList(),
            listed,
        )

        /** Seed 11's world at depth 2 under 6 anchors lists its top intermediate at index 6 of its specs. */
        private const val TOP_KEY = 6

        /** The same world's leaf issuer, the lower intermediate. */
        private const val LEAF_ISSUER_KEY = 7

        private val SECOND_WALK_SPENT =
            input(11, 3, 1, Preload(0), ReEncode(1, replace = true), Stuff(255, related = true, at = 2))

        val CORPUS: Map<String, WalkerFuzzInput> =
            linkedMapOf(
                // P6 and P8 on unmutated worlds: the deepest generated chain under the most anchors, and a root-issued leaf.
                "honest-depth9-200-anchors" to input(1, 9, 200),
                "honest-depth0-accepted" to input(2, 0, 5, revoked = false),
                // P8: AlgMismatch makes the leaf not strict DER, so NOT_DER at step 3 (it was an honest world before #471).
                "honest-name-encoding-alg-mismatch" to input(3, 3, 10, NameEncoding(1), AlgMismatch(0)),
                // Rounds 1–2: Recover + P3; round 2's OID case: UnsupportedOwnSig + P1 and P8.
                "round1-recover-leaf" to input(4, 2, 8, Recover(0)),
                "round2-recover-intermediate" to input(5, 3, 8, Recover(2)),
                "round2-unsupported-own-sig" to input(6, 2, 8, UnsupportedOwnSig(1)),
                // Round 3: SameKeyDecoy and CrossCertToNonAnchor under Permute, P4.
                "round3-decoy-crosscert-permute" to
                    input(7, 2, 8, SameKeyDecoy(0), CrossCertToNonAnchor(1), Permute(99), permuteSeed = 12_345),
                // Round 4: Recover(CertifiedBy) on a deeper child (P3 leaves the leaf's to residual 15) and a spent walk.
                "round4-certified-recover-stuff" to input(8, 3, 8, Recover(2, certifiedBy = 1), Stuff(300, true, 0)),
                // #134 F1: a dead branch's candidates change the NO_ISSUER label, never the rule (P3).
                "f1-dropped-plus-candidates" to
                    input(9, 3, 8, DropIntermediate(1), Stuff(5, true, 0), SelfSignedNonAnchor(0), revoked = false),
                // #134 F2: a cross-certified honest root (seed 17 presents one). Unmutated, so P6 sees a presented
                // candidate tried before the store's anchor; permuteSeed gives P4 its second order.
                "f2-cross-cert-root-order" to input(17, 2, 10, permuteSeed = 77),
                // #134 F6 and the P7 throw kinds, on the leaf issuer's key: a NotFound, never an ENGINE_ERROR.
                "f6-interrupted-verifier" to
                    input(11, 2, 6, throwKind = ThrowKind.INTERRUPTED, throwSelector = LEAF_ISSUER_KEY),
                "p7-assertion-error-verifier" to
                    input(11, 2, 6, throwKind = ThrowKind.ASSERTION, throwSelector = LEAF_ISSUER_KEY),
                "p7-stack-overflow-verifier" to
                    input(11, 2, 6, Stuff(3, true, 0), throwKind = ThrowKind.STACK_OVERFLOW, throwSelector = TOP_KEY),
                "p7-io-verifier" to
                    input(11, 2, 6, Recover(0, 2), throwKind = ThrowKind.IO, throwSelector = LEAF_ISSUER_KEY),
                "p7-runtime-verifier" to
                    input(11, 2, 6, SameKeyDecoy(0), throwKind = ThrowKind.RUNTIME, throwSelector = TOP_KEY),
                // A1: an anchor-certified CA bridges the dropped intermediate above intermediate 1 (P3 excluded, P2 kept).
                "a1-certified-bridge" to input(12, 3, 1, DropIntermediate(1), Recover(1, certifiedBy = 0)),
                // A1 the other way: the honest 9-certificate world is Rejected(FALLBACK_LIMIT), the bridged one Accepted.
                "a1-deep-certified-bridge" to
                    input(20, 9, 1, DropIntermediate(5), Recover(2, certifiedBy = 0), revoked = false),
                // A2: above FALLBACK_MAX_PRESENTED a walk without a path is PATH_BUDGET_EXCEEDED(FALLBACK_LIMIT).
                "a2-deep-unsupported-own-sig" to input(13, 9, 4, UnsupportedOwnSig(3)),
                "a2-deep-drop-intermediate" to input(14, 9, 4, DropIntermediate(4)),
                // A3: the reason is the leaf level's.
                "a3-drop-leaf-issuer" to input(15, 2, 4, DropIntermediate(0)),
                "a3-drop-higher-intermediate" to input(16, 4, 4, DropIntermediate(2)),
                // P8 with both: a NotFound walk, never Budget.
                "p8-unsupported-and-dropped" to input(19, 3, 4, UnsupportedOwnSig(2), DropIntermediate(0)),
                // Strict DER (§9.2): AlgMismatch on the leaf's issuer is skipped, and the only path left runs through it
                // (P8, NOT_DER); ReEncode presents a copy beside the honest issuer (P3: the clean path wins) or rewrites it
                // (P3: NOT_DER, a rejection), or rewrites the leaf (NOT_DER at step 3).
                "strict-der-alg-mismatch-intermediate" to input(21, 3, 8, AlgMismatch(1)),
                "strict-der-reencode-beside" to input(22, 3, 8, ReEncode(1, replace = false)),
                "strict-der-reencode-replace" to input(23, 3, 8, ReEncode(1, replace = true), revoked = false),
                "strict-der-reencode-leaf" to input(24, 2, 8, ReEncode(0, replace = true)),
                // Dead ends: a pad past MAX_DEPTH, a loop, a duplicate and refused end-entity issuers.
                "dead-ends" to
                    input(
                        18,
                        3,
                        12,
                        DepthPad(0, 20),
                        Loop(1),
                        Duplicate(0, 1),
                        EndEntityIssuer(0, 0, false),
                        EndEntityIssuer(1, 0, true),
                    ),
                // Round 5 (0.4, B149): Preload. The honest intermediate as a preload candidate decides as the honest
                // world (P8); a retired copy is the only path, a PRELOAD terminal (P1, P2, P8); a preload issuer under the
                // retired copy is the nested case, whose terminal is the copy's (B143, P2); and an attacker's related
                // candidate under the PRELOAD-only honest world (P3).
                "round5-preload-honest" to input(25, 3, 8, Preload(1)),
                "round5-preload-retired" to input(26, 3, 8, Preload(0, retired = true), revoked = false),
                "round5-preload-nested" to input(27, 4, 8, Preload(0), Preload(1, retired = true)),
                "round5-preload-recover" to input(28, 3, 8, Preload(1, retired = true), Recover(1), Stuff(4, true, 0)),
                // Round 5's listed part (#527, B149): one or two honest certificates above the leaf listed, so the layer
                // re-walks (P1, P5 and P9 on its paths): an otherwise honest world, one with a
                // clean alternative the re-walk reports, related junk that spends the re-walk's budget (P3's limit,
                // never PATH_BUDGET_EXCEEDED), an anchor-certified recovery (P3 lifted), and a retired preload copy.
                "round5-listed-honest" to input(29, 3, 8, listed = 1),
                "round5-listed-clean-alternative" to
                    input(
                        -1_329_460_179_368_699_969,
                        2,
                        5,
                        throwSelector = -508_008_880,
                        permuteSeed = -5_647_119_212_814_266_708,
                        listed = 1,
                    ),
                "round5-listed-rewalk-budget" to
                    input(
                        -96_970_275_502_306_604,
                        0,
                        9,
                        Stuff(294, true, 583_432_448),
                        revoked = false,
                        throwSelector = 2_134_944_337,
                        permuteSeed = -4_793_292_262_535_664_076,
                        listed = 2,
                    ),
                "round5-listed-certified-recover" to
                    input(
                        -8_649_952_649_074_860_064,
                        0,
                        7,
                        Recover(-1_687_284_574, certifiedBy = 375_627_691),
                        throwSelector = 438_770_451,
                        permuteSeed = -1_858_385_347_025_541_435,
                        listed = 2,
                    ),
                "round5-listed-preload-retired" to
                    input(26, 3, 8, Preload(0, retired = true), revoked = false, listed = 2),
                // A recovery certified by an anchor below the leaf, with something listed: P3's B149 exemption.
                "round5-listed-certified-deeper" to input(8, 3, 8, Recover(2, certifiedBy = 1), listed = 1),
                // #566: a re-encoded presented issuer above a preloaded one leaves a PRELOAD-only strict walk, decided
                // NOT_DER (P3's ReEncode exception); found by #564's soak with the issuer listed.
                "issue566-reencode-above-preload" to
                    input(
                        -7_285_923_941_058_041_825,
                        2,
                        12,
                        ReEncode(-1_380_166_357, replace = true),
                        Preload(1_325_605_292),
                        revoked = false,
                        throwSelector = 1_931_059_844,
                        permuteSeed = 187_497_550_141_397_537,
                    ),
                "issue566-reencode-above-preload-deep" to
                    input(
                        2_887_559_802_720_790_721,
                        9,
                        4,
                        DepthPad(145_770_814, 14),
                        SelfSignedNonAnchor(-1_515_787_509),
                        ReEncode(177_670_418, replace = true),
                        Preload(-356_539_515),
                        revoked = false,
                        throwSelector = 97_050_132,
                        permuteSeed = -7_448_779_193_034_111_136,
                    ),
                // The same two with the issuer listed, as the soak found them: before #566 the re-encoded chain was
                // accepted while the honest one was Rejected(ONECRL), a P3 failure.
                "issue566-reencode-above-preload-listed" to
                    input(
                        -7_285_923_941_058_041_825,
                        2,
                        12,
                        ReEncode(-1_380_166_357, replace = true),
                        Preload(1_325_605_292),
                        revoked = false,
                        throwSelector = 1_931_059_844,
                        permuteSeed = 187_497_550_141_397_537,
                        listed = 2,
                    ),
                "issue566-reencode-above-preload-deep-listed" to
                    input(
                        2_887_559_802_720_790_721,
                        9,
                        4,
                        DepthPad(145_770_814, 14),
                        SelfSignedNonAnchor(-1_515_787_509),
                        ReEncode(177_670_418, replace = true),
                        Preload(-356_539_515),
                        revoked = false,
                        throwSelector = 97_050_132,
                        permuteSeed = -7_448_779_193_034_111_136,
                        listed = 1,
                    ),
                // The nightly's: the PRELOAD walk's own path carries the listed certificate, and the exit keeps no path, so
                // nothing is re-walked (P9's trigger).
                "issue566-reencode-listed-on-preload-path" to
                    input(
                        4_040_481_307_327_637_697,
                        9,
                        4,
                        DepthPad(145_770_814, 14),
                        SelfSignedNonAnchor(-1_515_787_509),
                        ReEncode(177_670_482, replace = true),
                        Preload(-356_539_515),
                        revoked = false,
                        throwSelector = 97_050_132,
                        permuteSeed = -7_448_779_193_034_111_136,
                        listed = 1,
                    ),
                // B177: a re-encoded certificate hid the listed one above a preloaded one with no path to an anchor
                // (P3), shrunk from the soak's finds.
                "b177-reencode-hides-listed" to
                    input(
                        4_092_103_366_233_761_192,
                        6,
                        127,
                        ReEncode(234_881_023, replace = true),
                        Preload(-1, retired = true),
                        Preload(161_934_091),
                        revoked = false,
                        throwSelector = 2_122_236_169,
                        permuteSeed = 217_801_013_151_178_910,
                        listed = 1,
                    ),
                "b177-reencode-hides-two-listed" to
                    input(
                        -7_285_922_841_546_450_399,
                        4,
                        174,
                        ReEncode(-1_633_771_874, replace = true),
                        Preload(-1_474_362_837, retired = true),
                        Preload(52_538_368),
                        revoked = false,
                        throwSelector = -1_465_999_617,
                        permuteSeed = -98,
                        listed = 2,
                    ),
                // The second walk spends its budget on junk before the anchor the reference reaches, and before one whose
                // key the verifier throws on, which it does not.
                "issue566-second-walk-spent" to SECOND_WALK_SPENT,
                // P3's certified bridge over an honest PRELOAD-only walk that is NOT_DER, not over a walk NotFound.
                "issue566-certified-bridge" to
                    input(16_777_215, 5, 1, Recover(2, certifiedBy = 1), AlgMismatch(-1), Preload(0)),
                // The certified CA's only path runs through a leaf issuer that is not strict DER: NOT_DER, where the
                // honest world has no path.
                "issue566-certified-not-der" to
                    input(
                        0,
                        3,
                        1,
                        AlgMismatch(-65_537),
                        Preload(-65_233),
                        AlgMismatch(-908_996_911),
                        Recover(774_975_022, certifiedBy = 825_110_835),
                        ReEncode(1),
                    ),
                // The honest second walk ends at a preload certificate too, so B171 keeps the path and nothing is bridged.
                "issue566-certified-no-bridge" to
                    input(
                        11,
                        3,
                        1,
                        Recover(1, certifiedBy = 0),
                        AlgMismatch(2),
                        Preload(0),
                        Preload(2, retired = true),
                    ),
                "issue566-second-walk-spent-anchor-throws" to
                    input(
                        11,
                        3,
                        1,
                        Preload(0),
                        ReEncode(1, replace = true),
                        Stuff(255, related = true, at = 2),
                        throwKind = ThrowKind.RUNTIME,
                    ),
            )
    }
}
