// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.walker

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.NoIssuerReason
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.WalkStats
import dev.revokt.engine.evaluate.EPOCH
import dev.revokt.engine.evaluate.Run
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.generation
import dev.revokt.engine.evaluate.served
import dev.revokt.engine.evaluate.snapshot
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.walker.WalkerFuzzInput.ThrowKind
import dev.revokt.testing.AlgMismatch
import dev.revokt.testing.AttackerMutation
import dev.revokt.testing.ChainGenerator
import dev.revokt.testing.DropIntermediate
import dev.revokt.testing.NameEncoding
import dev.revokt.testing.Preload
import dev.revokt.testing.ReEncode
import dev.revokt.testing.Recover
import dev.revokt.testing.ReferenceWalker
import dev.revokt.testing.SplitMix64
import dev.revokt.testing.SymOids
import dev.revokt.testing.SymVerifier
import dev.revokt.testing.UnsupportedOwnSig
import dev.revokt.testing.World
import dev.revokt.testing.WorldMutation
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.IOException

/**
 * One walker-fuzzer input checked against spec §9.1's P1–P9 (`WalkerFuzzTest`). The world is
 * `ChainGenerator.generate` of the input; both walkers use the platform canonicaliser, and each walk starts with the
 * cross-call memo cleared. The decision runs through `decideWalkerHarness` (no step-3 `MAX_PRESENTED` cut, so a spent
 * walk reaches steps 6 to 8) inside `evaluate`, under `DEFAULT`, with a CRLite stub that maps the honest key to
 * `REVOKED` when [WalkerFuzzInput.revoked] (else `NOT_REVOKED`) and every other key to `NOT_ENROLLED`, and a fake
 * fallback that returns the reference walker's shortest path. That fallback never supplies a path in a generated world: a
 * `Budget` walk needs more than `FALLBACK_MAX_PRESENTED` certificates, where it is skipped, and the generator writes no
 * SKI-only link, so P2's fallback-key branch cannot fail here (#316 review N4); only its call count (P5) is exercised.
 * With a [ThrowKind] the verifier throws on every link
 * under one key of the world; P3, P6 and P8 are then not checked (the honest link may throw). From 0.4 (B149) the
 * world's preload set, which only the `Preload` world mutation fills, is passed to the candidate index and to the
 * reference: P1 and P2 cover `PRELOAD` terminals (with B143's first-recorded terminal), and P8 `Preload`. With
 * [WalkerFuzzInput.listed] the evaluation's L1/L2 stub lists one or two honest certificates above the leaf by issuer and
 * serial, as a OneCRL record does, so a copy of one is listed too and an attacker's certificate never is; P9 and the
 * re-walk halves of P1, P3 and P5 check the re-walk (#527); in a listed world P8's verdict clause still requires
 * `REVOKED` exactly when the honest key is revoked, and `ONECRL` exactly when the reference has no clean path. P9's listed-leaf clause cannot be reached here, since only certificates above the leaf are
 * listed and the generator gives every certificate its own serial: `RewalkTest` "(pl4) a hit on the leaf runs no
 * re-walk" and `PathLayerTest` (pl4) cover it. Three preload rules no generated
 * world can reach are the walker fixtures' (`WalkerPreloadTest`): `Preload` only moves honest plain CAs, so the issuer
 * rules and nameConstraints on a preload candidate are (au)'s; it always takes the certificate off the presented chain,
 * so a presented copy ending a `PRELOAD` path is (au)'s; and no property tells a `Found` walk from one whose budget ran
 * out after recording a `PRELOAD` path, which (aw) pins.
 *
 * Beyond §9.1, these hold in the code and are asserted too (tests only, as decided on #144): P1's path
 * is leaf-first, within `MAX_DEPTH`, without repeats and with JDK-CA issuers; P2's issuer identity (a found key is the
 * honest one, or a recovered key under `Recover(leaf, CertifiedBy)`); P4's equal `NotFound` walks and reported anchor;
 * P5's exact fallback count; P6 as `verifications == candidatesExplored == depth + 1`; P7's interrupt flag (#134 F6);
 * and the production `decide` agreeing with the harness within `MAX_PRESENTED`.
 */
@Suppress("LargeClass") // One checker per input for all nine §9.1 properties, sharing one world, walk and evaluation.
internal class WalkerFuzzRun(
    private val input: WalkerFuzzInput,
) {
    private val world = ChainGenerator.generate(input.seed, input.mutations, input.depth, input.anchors)
    private val at = "$input, applied ${world.mutations}"
    private val index = CandidateIndex(world.anchors, preload = world.preload)
    private val snapshot = WalkerHarness.snapshot(world.anchors)
    private val sym = world.verifier()

    /** The SPKI whose links throw, when [WalkerFuzzInput.throwKind] is set. */
    private val throwing: ByteArray? =
        if (input.throwKind == ThrowKind.NONE) {
            null
        } else {
            world.specs[input.throwSelector.mod(world.specs.size)].key.spki
        }

    /** The walker's throws so far: only [verifier] counts, so P7's interrupt expectation reads the walker's alone. */
    private var throws = 0

    /** The fuzzer's verifier: [sym], throwing on [throwing]'s links; [counted] for the walker's, not the reference's. */
    private inner class Throwing(
        private val counted: Boolean,
    ) : SignatureVerifier {
        override fun verify(
            sigAlg: ByteArray,
            spki: ByteArray,
            message: ByteArray,
            signature: ByteArray,
        ): VerifyResult {
            if (throwing != null && spki.contentEquals(throwing)) {
                if (counted) throws++
                throw throwable(input.throwKind)
            }
            return sym.verify(sigAlg, spki, message, signature)
        }

        override fun unsupportedOids(): Set<String> = sym.unsupportedOids()
    }

    private val verifier: SignatureVerifier = Throwing(counted = true)

    /** The honest world: the input's world mutations only (P3's, and where `listed` is drawn from). */
    private val honestWorld: World by lazy {
        ChainGenerator.generate(
            input.seed,
            input.mutations.filterIsInstance<WorldMutation>(),
            input.depth,
            input.anchors,
        )
    }

    /**
     * The L1/L2 stub's list (§9.1 `listed`, B149): the issuer and serial of [WalkerFuzzInput.listed] distinct
     * certificates of the honest world above the leaf (its presented issuers, its preload and its anchor), drawn from
     * the seed, so the honest and the mutated world list the same ones.
     */
    private val listedIds: Set<Pair<ByteString, ByteString>> by lazy {
        if (input.listed == 0) return@lazy emptySet()
        val h = honestWorld
        val above = h.presented.drop(1) + h.preload + h.anchors[h.honestAnchor]
        val ids = above.mapNotNull(::issuerAndSerial).distinct()
        SplitMix64(input.seed xor LISTED_SALT).shuffled(ids).take(input.listed).toSet()
    }

    private fun isListed(der: ByteArray): Boolean = issuerAndSerial(der)?.let { it in listedIds } ?: false

    /** The stub as the layer reads it: a hit on a listed certificate of the path. */
    private val evidence =
        PathEvidence { path, i ->
            val c = path[i]
            if (c != null && (c.issuerRaw.toByteString() to c.serial.toByteString()) in listedIds) {
                listOf("listed")
            } else {
                emptyList()
            }
        }

    /** The reference and the fake fallback built on it, with their own verifier, which never sets the flag back. */
    private val reference =
        ReferenceWalker(world.anchors, Throwing(counted = false), preload = world.preload, listed = ::isListed)

    /**
     * Whether the presented leaf is strict DER (spec §9.2): one that is not (`AlgMismatch` or `ReEncode` on it) is
     * `NOT_DER` at decision step 3, before any walk, while [walk] still walks it, since the walker takes the leaf as given.
     */
    private val leafStrict: Boolean by lazy {
        val parsed = CertificateParser.parse(world.presented[0]) as? CertificateParse.Parsed ?: fail("the leaf fails")
        index.cert(parsed.certificate).strictDer
    }

    /** Recover with an anchor-certified key on any child, and on the leaf. */
    private val certified = world.mutations.filterIsInstance<Recover>().filter { it.certifiedBy != null }
    private val leafCertified = certified.any { it.child.mod(world.depth + 1) == 0 }

    /** What [check] saw of the re-walk and of P3, for the committed inputs' own assertions (`WalkerFuzzCorpusTest`). */
    class Outcome(
        val rewalkEnd: RewalkEnd?,
        val pathsFound: Int,
        val onecrl: Boolean,
        val p3: P3,
    )

    /** How P3 applied: not at all, lifted (and why), one of the certified bridge's clauses, or both clauses checked. */
    enum class P3 { NONE, LEAF_CERTIFIED, LISTED_CERTIFIED, BRIDGED, NOT_DER_BRIDGED, CHECKED }

    fun check(): Outcome {
        val presented = world.presented
        val refKeys = reference.walk(presented)
        val byName = reference.walkByName(presented)
        val walk = walk(presented, verifier)
        p1(walk)
        p2(walk, Reference(refKeys, byName, reference.walkPreload(presented), reference.walkPreloadByName(presented)))
        p5(walk)
        val evaluated = evaluate(world, verifier, reference)
        decisionProperties(walk, evaluated, refKeys)
        rewalk(walk, evaluated)
        p9(walk, evaluated, refKeys + reference.walkPreload(presented), byName)
        production(evaluated.decision, stepEight = walk is Walk.Found && stepEight(walk, evaluated))
        p4(walk)
        var p3 = P3.NONE
        if (input.throwKind == ThrowKind.NONE) {
            p6(walk)
            if (world.mutations.none { it is Preload }) p8(walk, evaluated) else preloaded(walk, evaluated)
            p3 = p3(walk, evaluated)
        }
        val detail = evaluated.decision.detail
        return Outcome(detail.rewalkEnd, detail.pathsFound, Rule.ONECRL in evaluated.verdict.firedRules, p3)
    }

    /** The decision's status for this input, for the committed inputs' own assertions (`WalkerFuzzCorpusTest`). */
    fun status(): PathStatus = evaluate(world, verifier, reference).decision.path.status

    private fun fail(message: String): Nothing = throw AssertionError("$message; $at")

    private fun ensure(
        condition: Boolean,
        message: () -> String,
    ) {
        if (!condition) fail(message())
    }

    private fun certs(presented: List<ByteArray>): List<Cert> =
        presented.map {
            val parsed = CertificateParser.parse(it) as? CertificateParse.Parsed ?: fail("a generated cert fails")
            index.cert(parsed.certificate)
        }

    private fun walk(
        presented: List<ByteArray>,
        v: SignatureVerifier,
    ): Walk {
        val certs = certs(presented)
        return interruptChecked("the walk") {
            reconstruct(certs, index, v, v.unsupportedOids(), lruMap(RevoktLimits.CROSS_CALL_MEMO_ENTRIES))
        }
    }

    /**
     * P7, #134 F6: [block] with the interrupt flag cleared first; afterwards the flag is set exactly when the walker's
     * verifier threw an `InterruptedException` during it, which the walker caught and set the flag again for.
     */
    private fun <T> interruptChecked(
        what: String,
        block: () -> T,
    ): T {
        Thread.interrupted()
        val before = throws
        val result = block()
        val interrupted = Thread.interrupted()
        val expected = input.throwKind == ThrowKind.INTERRUPTED && throws > before
        ensure(interrupted == expected) { "P7: interrupt flag $interrupted after $what, ${throws - before} throws" }
        return result
    }

    /** Whether [issuer]'s key verifies [child] under the fuzzer's verifier, a throwing link never. */
    private fun verifies(
        child: Cert,
        issuer: Cert,
    ): Boolean =
        !(throwing != null && issuer.spki.contentEquals(throwing)) &&
            sym.verify(child.tbsSigAlg, issuer.spki, child.tbs, child.sig) == VerifyResult.VERIFIED

    /**
     * P1: the found path is sound under the fuzzer's verifier, a throwing link never verified, and every certificate on
     * it above the leaf is strict DER (the walker skips the others, §9.2); its terminal is an anchor, or (B149) for a
     * `PRELOAD` terminal a preload certificate.
     */
    private fun p1(walk: Walk) {
        if (walk !is Walk.Found) return
        ensure(walk.leafKey == walk.path.certs[1].spkiHash) { "P1: the leaf key is not the path's second" }
        ensure(
            walk.path.certs
                .drop(1)
                .all { it.strictDer },
        ) { "P1: a path certificate is not strict DER" }
        WalkSoundness.assertSound(walk.path, walk.path.certs[0], index, ::verifies, "P1: $at")
    }

    /** P2: the bracket against the reference, and the generator's issuer identity. */
    private fun p2(
        walk: Walk,
        ref: Reference,
    ) {
        when (walk) {
            is Walk.Found -> {
                val key = walk.leafKey.hex()
                if (walk.path.terminal == TerminalKind.PRELOAD) {
                    ensure(ref.byName.isEmpty()) { "P2: PRELOAD but the reference has ${ref.byName} by name" }
                    ensure(key in ref.preloadKeys) { "P2: PRELOAD key $key not in the reference's ${ref.preloadKeys}" }
                    firstRecorded(walk)
                } else {
                    ensure(key in ref.keys) { "P2: Found key $key not in the reference's ${ref.keys}" }
                }
                val allowed = if (leafCertified) world.recoveredKeys + world.honestKey else listOf(world.honestKey)
                ensure(key in allowed) { "P2: Found key $key is neither the honest key nor a certified recovery" }
            }

            is Walk.NotFound -> {
                ensure(ref.byName.isEmpty()) { "P2: NotFound but the reference has ${ref.byName} by name" }
                ensure(ref.preloadByName.isEmpty()) { "P2: NotFound but the reference has ${ref.preloadByName}" }
            }

            // The walk stops at its first path, so a spent one has none; the decision half is in decisionProperties.
            is Walk.Budget -> {}
        }
    }

    /**
     * P2 (B143): a `PRELOAD` path is the first whose search ended with no anchor, so its terminal has no preload issuer
     * the walk explored and saw verify: none related, off the path, not a loop, strict DER, able to issue there and
     * verifying the terminal, when the path left room to explore the terminal's candidates (fewer than `MAX_DEPTH + 1`
     * certificates). Such an issuer's own search would have ended first and been recorded instead.
     */
    private fun firstRecorded(walk: Walk.Found) {
        val path = walk.path.certs
        if (path.size > RevoktLimits.MAX_DEPTH) return
        val terminal = path.last()
        val seen = path.map { it.bytesHash }.toSet()
        val earlier =
            index
                .related(certs(world.presented), terminal, seen)
                .filter { c -> index.isPreloadBytes(c) && c.strictDer }
                .filterNot { c ->
                    path.any { it.subjectRaw.contentEquals(c.subjectRaw) && it.spki.contentEquals(c.spki) }
                }.filter { c -> c.issuer.mayIssue(path.size - 1, RequiredEku.SERVER_AUTH) && verifies(terminal, c) }
                .toList()
        ensure(earlier.isEmpty()) { "P2 (B143): the PRELOAD terminal has a preload issuer recorded first: $earlier" }
    }

    /** P5: one budget, spent exactly on `Budget` (the generator writes no nameConstraints). */
    private fun p5(walk: Walk) {
        val s = walk.stats
        ensure(s.verifications <= s.candidatesExplored) { "P5: ${s.verifications} verifications > explorations" }
        ensure(s.candidatesExplored <= RevoktLimits.MAX_EXPLORED) { "P5: ${s.candidatesExplored} explorations" }
        if (walk is Walk.Budget) {
            ensure(s.candidatesExplored == RevoktLimits.MAX_EXPLORED) { "P5: Budget with the budget unspent: $s" }
        }
    }

    private fun evaluate(
        w: World,
        v: SignatureVerifier,
        ref: ReferenceWalker,
    ): Decided {
        val fallback = FakeFallback { ref.path(it) }
        val honest = w.honestKey
        val engine =
            StubEngine { key ->
                when {
                    key.hex() != honest -> CrliteQueryResult.NOT_ENROLLED
                    input.revoked -> CrliteQueryResult.REVOKED
                    else -> CrliteQueryResult.NOT_REVOKED
                }
            }
        val generations =
            if (listedIds.isEmpty()) {
                snapshot()
            } else {
                GenerationSnapshot(
                    EPOCH,
                    mapOf(
                        Dataset.CRLITE to generation().served(),
                        Dataset.ONECRL to generation().copy(pathEvidence = evidence),
                    ),
                )
            }
        val run =
            Run(w.presented, snapshot = generations, engine = engine) { now ->
                val context = DecideContext(v, v.unsupportedOids(), memo(), fallback, now, platformOnly = false)
                decideWalkerHarness(w.presented, index, snapshot, context)
            }
        val evaluated = interruptChecked("evaluate") { run.evaluate() }
        val decision = evaluated.decision ?: fail("no decision: ${evaluated.verdict}")
        return Decided(evaluated.verdict, decision, fallback.calls)
    }

    private fun memo() =
        lruMap<Pair<okio.ByteString, okio.ByteString>, VerifyResult>(RevoktLimits.CROSS_CALL_MEMO_ENTRIES)

    /** The decision-level halves of P1, P2, P5 and P7. */
    private fun decisionProperties(
        walk: Walk,
        d: Decided,
        refKeys: Set<String>,
    ) {
        val decision = d.decision
        val status = decision.path.status
        // A leaf that is not strict DER is NOT_DER at step 3: decide never walks or falls back.
        if (!leafStrict) {
            ensure(status == PathStatus.NOT_DER && decision.detail.walkStats == WalkStats(0, 0)) {
                "a leaf that is not strict DER decided $status, ${decision.detail.walkStats}"
            }
            ensure(d.fallbackCalls == 0) { "P5: the fallback ran for a leaf that is not strict DER" }
            ensure(Rule.ENGINE_ERROR !in d.verdict.firedRules) { "P7: ENGINE_ERROR in ${d.verdict}" }
            return
        }
        ensure(decision.detail.walkStats == walk.stats) { "decide's walk differs: ${decision.detail.walkStats}" }
        if (walk is Walk.Found && !notStrictExit(walk, d)) {
            // A PRELOAD walk runs the fallback first; the reference's, anchors only, has no path where the walk had none.
            ensure(status == PathStatus.FOUND && !decision.detail.usedFallback) { "P1: Found walk decided $status" }
            // A re-walk may report another path it found and add keys (P9 checks them); the walk's key leads otherwise.
            if (decision.detail.rewalkEnd == null) {
                ensure(
                    decision.detail.reportedPathSha256s == walk.path.certs.map { it.bytesHash },
                ) { "P1: reported path" }
                ensure(decision.issuerKeys == listOf(walk.leafKey)) { "P1: decision keys ${decision.issuerKeys}" }
            } else {
                ensure(walk.leafKey in decision.issuerKeys) { "P1: the walk's key is not among ${decision.issuerKeys}" }
            }
            ensure(
                decision.detail.terminalKind == walk.path.terminal,
            ) { "P1: terminal ${decision.detail.terminalKind}" }
            ensure((decision.path.anchorCertSha256 == null) == (walk.path.terminal == TerminalKind.PRELOAD)) {
                "P1: anchorCertSha256 against terminal ${walk.path.terminal}"
            }
        }
        // P2: a spent walk carries no key; only a fallback path's key, one of the reference's, is evaluated.
        if (status == PathStatus.PATH_BUDGET_EXCEEDED) {
            val keys = decision.issuerKeys
            ensure(
                keys.isEmpty() || (keys.size == 1 && decision.detail.usedFallback && keys[0].hex() in refKeys),
            ) { "P2: PATH_BUDGET_EXCEEDED with keys $keys" }
        }
        noPathRevoked(d)
        // P5: the fallback runs once on a walk without a path within FALLBACK_MAX_PRESENTED, else never.
        val pathless = walk !is Walk.Found || walk.path.terminal == TerminalKind.PRELOAD
        val expected = if (pathless && world.presented.size <= RevoktLimits.FALLBACK_MAX_PRESENTED) 1 else 0
        ensure(d.fallbackCalls == expected) { "P5: the fallback ran ${d.fallbackCalls} times, expected $expected" }
        // P7: no ENGINE_ERROR, which DEFAULT would allow.
        ensure(Rule.ENGINE_ERROR !in d.verdict.firedRules) { "P7: ENGINE_ERROR in ${d.verdict}" }
        ensure(d.verdict.findings.none { it is Finding.EngineError }) { "P7: an EngineError finding: ${d.verdict}" }
    }

    /**
     * P2 with no path (§5.1 step 7 "With no path"): `REVOKED` fires exactly when the honest key is revoked, is another
     * presented certificate's and signed the leaf. A verifier that throws may leave that unsaid, never the reverse.
     */
    private fun noPathRevoked(d: Decided) {
        if (d.decision.path.status != PathStatus.NO_ISSUER) return
        val presented = certs(world.presented)
        val leaf = presented.first()
        val sym = SymVerifier(world.ok, world.unsupported)
        val issued =
            presented.drop(1).any {
                it.spkiHash.hex() == world.honestKey &&
                    sym.verify(leaf.tbsSigAlg, it.spki, leaf.tbs, leaf.sig) == VerifyResult.VERIFIED
            }
        val want = input.revoked && issued
        val fired = Rule.REVOKED in d.verdict.firedRules
        ensure(fired == want || (want && input.throwKind != ThrowKind.NONE)) {
            "P2: no path, the honest key revoked ${input.revoked}, presented and verifying $issued: ${d.verdict}"
        }
    }

    /**
     * §5.1 step 6 (#566, B171) and step 8 (B177): whether [d] is a `PRELOAD`-only walk's strict-DER exit, `NOT_DER` or a
     * spent second walk's `PATH_BUDGET_EXCEEDED`; if so, a presented certificate is not strict DER and the decision keeps
     * no path, and after step 6 no key. The exit is checked, not trusted: the second walk, replayed, gives the status
     * step 6 must have left, and where it spends no budget the reference, which has none, agrees with it on whether an
     * anchor is reached (by name exactly). Where step 6 left the path, `NOT_DER` needs that the reference has no clean path of any DER by
     * name, and a path kept with no `ONECRL` that it has one.
     */
    private fun notStrictExit(
        walk: Walk.Found,
        d: Decided,
    ): Boolean {
        val decision = d.decision
        if (walk.path.terminal != TerminalKind.PRELOAD || decision.detail.usedFallback) return false
        val status = decision.path.status
        val stepEight = stepEight(walk, d)
        val want =
            when {
                second is Walk.Budget -> PathStatus.PATH_BUDGET_EXCEEDED
                secondAnchored || stepEight -> PathStatus.NOT_DER
                else -> PathStatus.FOUND
            }
        ensure(status == want) { "P1: a PRELOAD walk decided $status, its second walk $second gives $want" }
        if (secondAnchored) {
            ensure(reference.walkAnyDer(world.presented).isNotEmpty()) { "P1: NOT_DER with no anchor path of any DER" }
        } else if (second !is Walk.Budget) {
            val hidden = reference.walkAnyDerByName(world.presented)
            ensure(hidden.isEmpty()) { "P1: a PRELOAD walk decided $status beside an anchor path of any DER: $hidden" }
            hiddenHit(d, stepEight)
        }
        if (want == PathStatus.FOUND) return false
        ensure(certs(world.presented).any { !it.strictDer }) { "P1: a PRELOAD walk decided $status with all strict" }
        // Step 8's exit keeps the keys, so step 7 still queries them; step 6's has none.
        ensure(decision.issuerKeys.isEmpty() != stepEight && decision.detail.reportedPathSha256s.isEmpty()) {
            "P1: a PRELOAD walk decided $status keeps a path, or ${decision.issuerKeys.size} keys"
        }
        return true
    }

    /** B177 both ways, on a `PRELOAD` path step 6 left: [stepEight] says whether step 8 took it away. */
    private fun hiddenHit(
        d: Decided,
        stepEight: Boolean,
    ) {
        if (stepEight) {
            val clean = reference.walkCleanAnyDerByName(world.presented)
            ensure(listedIds.isNotEmpty() && clean.isEmpty()) { "P9: step 8's NOT_DER beside clean keys $clean" }
        } else if (listedIds.isNotEmpty() && Rule.ONECRL !in d.verdict.firedRules) {
            ensure(reference.walkCleanAnyDer(world.presented).isNotEmpty()) {
                "P9: a PRELOAD walk decided ${d.verdict} with no clean path of any DER"
            }
        }
    }

    /** Whether the decision is step 8's `NOT_DER` (B177), not step 6's, whose second walk then reached no anchor. */
    private fun stepEight(
        walk: Walk.Found,
        d: Decided,
    ): Boolean =
        leafStrict &&
            walk.path.terminal == TerminalKind.PRELOAD &&
            d.decision.path.status == PathStatus.NOT_DER &&
            second !is Walk.Budget &&
            !secondAnchored

    private val secondAnchored: Boolean
        get() = (second as? Walk.Found)?.path?.terminal == TerminalKind.ANCHOR

    private val second: Walk by lazy { secondWalk() }

    /** Step 6's second walk, which does not skip certificates that are not strict DER. */
    private fun secondWalk(
        presented: List<ByteArray> = world.presented,
        v: SignatureVerifier = verifier,
    ): Walk =
        interruptChecked("the second walk") {
            reconstruct(
                certs(presented),
                index,
                v,
                v.unsupportedOids(),
                memo(),
                RequiredEku.SERVER_AUTH,
                strictDer = false,
            )
        }

    /** The production `decide` agrees with the harness within step 3's cut, and cuts above it with no walk. */
    private fun production(
        harness: PathDecision,
        stepEight: Boolean,
    ) {
        val fallback = FakeFallback { reference.path(it) }
        val context =
            DecideContext(verifier, verifier.unsupportedOids(), memo(), fallback, WalkerHarness.NOW, false)
        val prod = interruptChecked("the production decide") { decide(world.presented, index, snapshot, context) }
        val within =
            world.presented.size <= RevoktLimits.MAX_PRESENTED &&
                world.presented.sumOf { it.size.toLong() } <= RevoktLimits.MAX_PRESENTED_BYTES
        if (!leafStrict) {
            // Step 3's leaf checks precede its cut: a leaf that is not strict DER is NOT_DER however long the chain.
            ensure(prod.path.status == PathStatus.NOT_DER && fallback.calls == 0) {
                "decide ${prod.path.status} for a leaf that is not strict DER, fallback ${fallback.calls}"
            }
        } else if (within && stepEight) {
            // The harness decision is the one step 8 left (B177); decide's own is the PRELOAD path it took away.
            ensure(prod.path.status == PathStatus.FOUND && prod.detail.terminalKind == TerminalKind.PRELOAD) {
                "decide ${prod.path.status}(${prod.path.reason}) before step 8's NOT_DER"
            }
        } else if (within) {
            ensure(prod.path.status == harness.path.status && prod.path.reason == harness.path.reason) {
                "decide ${prod.path.status}(${prod.path.reason}) differs from the harness's ${harness.path.status}"
            }
            // The harness decision is the one the layer left: a re-walk may have added keys to it.
            if (harness.detail.rewalkEnd == null) {
                ensure(prod.issuerKeys == harness.issuerKeys) { "decide's keys differ from the harness's" }
            }
        } else {
            ensure(
                prod.path.status == PathStatus.PATH_BUDGET_EXCEEDED &&
                    prod.path.reason == PathReason.EXPLORATION_BUDGET &&
                    prod.issuerKeys.isEmpty() &&
                    fallback.calls == 0,
            ) { "the step-3 cut: ${prod.path.status}(${prod.path.reason}), fallback ${fallback.calls}" }
        }
    }

    /**
     * The re-walk halves of P1 and P5, and P9's trigger, count and choice (B149).
     *
     * - **Trigger:** with something listed, a decision whose path the walk found (no fallback path) re-walks exactly when
     *   that path carries a listed certificate and the leaf is not listed (onecrl.md §4); with nothing listed, never.
     *   A `PRELOAD`-only walk's strict-DER exit ([notStrictExit]) keeps no path, so it re-walks nothing.
     * - **Replay:** the evaluation's re-walk is replayed from the state it started in: a first walk of its own over a
     *   fresh memo, then [enumerate] over that memo with this stub's clean test and the stop rule written out here (the
     *   first clean `ANCHOR` path, or the first clean `PRELOAD` one after a `PRELOAD` first walk). Every path it completes
     *   starts at the presented leaf and is sound (P1); its own counters obey P5 under its fresh budgets; it ends as the
     *   evaluation's did, a spent one never giving `PATH_BUDGET_EXCEEDED`.
     * - **Choice:** the distinct paths, the first walk's first, are the decision's `pathsFound`; the reported path is the
     *   one onecrl.md §4's aggregation picks among them, and the keys are its key, then every path's, each once.
     */
    private fun rewalk(
        walk: Walk,
        d: Decided,
    ) {
        val detail = d.decision.detail
        if (detail.rewalkEnd == RewalkEnd.BUDGET) {
            ensure(d.decision.path.status != PathStatus.PATH_BUDGET_EXCEEDED) { "P5: a spent re-walk demoted the walk" }
        }
        val leaf = certs(world.presented)[0]
        val found =
            (walk as? Walk.Found)?.takeIf {
                // Step 6's exit re-walks nothing; step 8's comes after any re-walk.
                leafStrict && !detail.usedFallback && (!notStrictExit(it, d) || stepEight(it, d))
            }
        val hit = found != null && found.path.certs.any(::listedCert) && !listedCert(leaf)
        ensure((detail.rewalkEnd != null) == hit) { "P9: re-walk ${detail.rewalkEnd}, expected one: $hit" }
        if (detail.rewalkEnd == null) {
            // P9: with no re-walk the decision counts its one path, or none.
            val one = if (d.decision.path.status == PathStatus.FOUND) 1 else 0
            ensure(detail.pathsFound == one) { "P9: pathsFound ${detail.pathsFound} with no re-walk, want $one" }
            return
        }
        val end = checkNotNull(detail.rewalkEnd)
        val first = checkNotNull(found).path
        val paths = linkedMapOf(first.certs.map { it.bytesHash } to first)
        val afterPreload = first.terminal == TerminalKind.PRELOAD
        val run =
            interruptChecked("the re-walk") {
                val local: VerificationMemo = HashMap()
                val crossCall = memo()
                val certs = certs(world.presented)
                reconstruct(certs, index, verifier, verifier.unsupportedOids(), crossCall, memo = local)
                enumerate(
                    certs,
                    index,
                    verifier,
                    verifier.unsupportedOids(),
                    crossCall,
                    RequiredEku.SERVER_AUTH,
                    local,
                ) { path ->
                    ensure(path.certs[0].bytesHash == leaf.bytesHash) { "P1 (re-walk): a path from another leaf" }
                    ensure(path.certs.drop(1).all { it.strictDer }) { "P1 (re-walk): a certificate not strict DER" }
                    WalkSoundness.assertSound(path, leaf, index, ::verifies, "P1 (re-walk): $at")
                    paths.putIfAbsent(path.certs.map { it.bytesHash }, path)
                    val stopsAt = if (afterPreload) TerminalKind.PRELOAD else TerminalKind.ANCHOR
                    path.certs.none(::listedCert) && path.terminal == stopsAt
                }
            }
        val s = run.stats
        ensure(s.verifications <= s.candidatesExplored) { "P5 (re-walk): $s" }
        ensure(
            s.candidatesExplored <= RevoktLimits.MAX_EXPLORED,
        ) { "P5 (re-walk): ${s.candidatesExplored} explorations" }
        if (run.end == RewalkEnd.BUDGET) {
            ensure(s.candidatesExplored == RevoktLimits.MAX_EXPLORED) { "P5 (re-walk): BUDGET with the budget unspent" }
        }
        ensure(run.end == end) { "P5 (re-walk): it ended ${run.end} here and $end in the evaluation" }
        // Step 8's exit (B177) keeps none of the paths found.
        if (!stepEight(checkNotNull(found), d)) chosen(paths.values.toList(), d.decision, d.verdict)
    }

    /** P9 on a re-walked decision: [paths] (distinct, in the order found) are counted, chosen from and keyed. */
    private fun chosen(
        paths: List<WalkPath>,
        decision: PathDecision,
        verdict: Verdict,
    ) {
        ensure(
            paths.size == decision.detail.pathsFound,
        ) { "P9: pathsFound ${decision.detail.pathsFound}, ${paths.size}" }
        val anchored = paths.filter { it.terminal == TerminalKind.ANCHOR }.ifEmpty { paths }
        val reported = anchored.firstOrNull { p -> p.certs.none(::listedCert) } ?: anchored.first()
        ensure(decision.detail.reportedPathSha256s == reported.certs.map { it.bytesHash }) {
            "P9: reported ${decision.detail.reportedPathSha256s.map { it.hex().take(8) }}, aggregation picks $reported"
        }
        val keys = (listOf(reported) + paths).map { it.certs[1].spkiHash }.distinct()
        ensure(decision.issuerKeys == keys) { "P9: keys ${decision.issuerKeys}, the paths give $keys" }
        // Through to the verdict: Verdict.path carries those keys and the reported path's anchor, or none at PRELOAD.
        ensure(verdict.path.issuerSpkiSha256s.map { it.toByteString() } == keys) { "P9: Verdict.path keys" }
        val anchor =
            reported.certs
                .last()
                .bytesHash
                .takeIf { reported.terminal == TerminalKind.ANCHOR }
        ensure(verdict.path.anchorCertSha256?.toByteString() == anchor) { "P9: Verdict.path anchor, want $anchor" }
    }

    private fun listedCert(c: Cert): Boolean = (c.issuerRaw.toByteString() to c.serial.toByteString()) in listedIds

    /**
     * P9 (B149; `listed` non-empty, under `DEFAULT`, no limit hit by the first walk): a listed leaf runs no re-walk and
     * fires `ONECRL`; `ONECRL` after a re-walk that spent no budget leaves the reference no clean path by name; without
     * `ONECRL` the reported path holds no listed certificate and ends at an anchor whenever the reference has a key by
     * name; and the keys are distinct, each one of the reference's ([refAll], anchor- and preload-terminal).
     */
    private fun p9(
        walk: Walk,
        d: Decided,
        refAll: Set<String>,
        byName: Set<String>,
    ) {
        if (listedIds.isEmpty() || !leafStrict) return
        val decision = d.decision
        val detail = decision.detail
        if (walk is Walk.Budget || decision.path.status == PathStatus.PATH_BUDGET_EXCEEDED) return
        val reported = detail.reportedPathSha256s
        val onecrl = Rule.ONECRL in d.verdict.firedRules
        if (isListed(world.presented[0]) && reported.isNotEmpty()) {
            ensure(onecrl && detail.rewalkEnd == null) { "P9: a listed leaf decided ${d.verdict}, ${detail.rewalkEnd}" }
        }
        if (onecrl && detail.rewalkEnd == RewalkEnd.COMPLETE) {
            val clean = reference.walkCleanByName(world.presented)
            ensure(clean.isEmpty()) { "P9: ONECRL after a complete re-walk, but the reference has clean keys $clean" }
        }
        if (!onecrl && reported.isNotEmpty()) cleanReported(reported, detail.terminalKind, byName)
        val keys = decision.issuerKeys.map { it.hex() }
        ensure(keys.distinct() == keys) { "P9: repeated keys $keys" }
        ensure(refAll.containsAll(keys)) { "P9: keys $keys outside the reference's $refAll" }
    }

    /** P9 without `ONECRL`: the [reported] path holds no listed certificate, and is `ANCHOR`-terminal beside [byName]. */
    private fun cleanReported(
        reported: List<ByteString>,
        terminal: TerminalKind?,
        byName: Set<String>,
    ) {
        val ders =
            (world.presented + world.anchors + world.preload + world.certificates).associateBy {
                it.toByteString().sha256()
            }
        for (hash in reported) {
            val der = ders[hash]
            ensure(der != null) { "P9: the reported path holds a certificate the world never issued" }
            ensure(!isListed(checkNotNull(der))) { "P9: no ONECRL, but the reported path holds a listed certificate" }
        }
        if (byName.isNotEmpty()) ensure(terminal == TerminalKind.ANCHOR) { "P9: a $terminal path beside $byName" }
    }

    /** P4: the same world in a second order of `presented[1..]`. */
    private fun p4(walk: Walk) {
        val presented = world.presented
        val other = listOf(presented[0]) + SplitMix64(input.permuteSeed).shuffled(presented.drop(1))
        val again = walk(other, verifier)
        if (walk is Walk.Budget || again is Walk.Budget) {
            for ((a, b) in listOf(walk to again, again to walk)) {
                ensure(a !is Walk.Budget || b is Walk.Budget || b is Walk.Found) { "P4: Budget against $b" }
            }
            return
        }
        ensure(walk::class == again::class) { "P4: $walk in one order, $again in the other" }
        if (walk is Walk.Found && again is Walk.Found) {
            if (!leafCertified) ensure(walk.leafKey == again.leafKey) { "P4: the leaf key depends on the order" }
            ensure(walk.path.terminal == again.path.terminal) { "P4: the terminal kind depends on the order" }
            if (certified.isEmpty() && walk.path.terminal == TerminalKind.ANCHOR) {
                ensure(
                    walk.path.certs
                        .last()
                        .bytesHash ==
                        again.path.certs
                            .last()
                            .bytesHash,
                ) {
                    "P4: the anchor depends on the order"
                }
            }
        }
        if (walk is Walk.NotFound && again is Walk.NotFound) {
            ensure(walk.reason == again.reason) { "P4: NotFound reasons ${walk.reason}, ${again.reason}" }
            ensure(walk.stats.candidatesExplored == again.stats.candidatesExplored) { "P4: NotFound explorations" }
            ensure(walk.unsupportedOids == again.unsupportedOids) { "P4: NotFound unsupportedOids" }
        }
    }

    /** P6: an unmutated world costs one exploration and one verification per link. */
    private fun p6(walk: Walk) {
        if (world.mutations.isNotEmpty()) return
        val links = world.depth + 1
        ensure(walk is Walk.Found && walk.leafKey.hex() == world.honestKey) { "P6: honest world $walk" }
        ensure(walk.stats.verifications == links && walk.stats.candidatesExplored == links) {
            "P6: ${walk.stats} for $links links"
        }
    }

    /** P8: honest acceptance under world mutations only. */
    private fun p8(
        walk: Walk,
        d: Decided,
    ) {
        val applied = world.mutations
        if (applied.any { it !is WorldMutation }) return
        val path = d.decision.path
        val small = world.presented.size <= RevoktLimits.FALLBACK_MAX_PRESENTED
        val dropped = applied.filterIsInstance<DropIntermediate>()
        val unsupported = applied.any { it is UnsupportedOwnSig }
        if (applied.any { it is AlgMismatch }) return p8NotDer(walk, d, applied, small)
        when {
            applied.all { it is NameEncoding } -> {
                honestAccepted(walk, d)
            }

            unsupported && dropped.isEmpty() -> {
                ensure(walk is Walk.NotFound && SymOids.UNSUPPORTED_SIGNATURE in walk.unsupportedOids) {
                    "P8: UnsupportedOwnSig $walk"
                }
                notFound(path, small, PathReason.UNSUPPORTED_ALGORITHM)
            }

            dropped.isNotEmpty() && !unsupported -> {
                // A3: the reason is the leaf level's, so only a dropped leaf issuer leaves the leaf no candidate.
                val leafIssuer = dropped.any { it.target.mod(world.depth) == 0 }
                val reason = if (leafIssuer) NoIssuerReason.NO_CANDIDATE else NoIssuerReason.UNANCHORED
                ensure(walk is Walk.NotFound && walk.reason == reason) { "P8: DropIntermediate $walk, want $reason" }
                notFound(path, small, noIssuerReason(reason))
            }

            // Both: the reason depends on which of them the leaf level meets first; the walk still ends without a path.
            else -> {
                ensure(walk is Walk.NotFound) { "P8: UnsupportedOwnSig and DropIntermediate $walk" }
                ensure(
                    if (small) path.status == PathStatus.NO_ISSUER else path.reason == PathReason.FALLBACK_LIMIT,
                ) { "P8: UnsupportedOwnSig and DropIntermediate decided ${path.status}(${path.reason})" }
            }
        }
    }

    /**
     * P8's first clause: an honest world is `Found` with the honest key, and rejected exactly when it is revoked. In a
     * listed world (B149) `REVOKED` still fires exactly when the honest key is revoked, `ONECRL` exactly when the
     * reference has no clean path of the aggregated kind (a spent re-walk excepted, which may fire it beside a clean
     * path it never reached), and the verdict's rule is the first of them in `Rule.PRECEDENCE`.
     */
    private fun honestAccepted(
        walk: Walk,
        d: Decided,
    ) {
        val path = d.decision.path
        ensure(walk is Walk.Found && walk.leafKey.hex() == world.honestKey) { "P8: honest world $walk" }
        ensure(path.status == PathStatus.FOUND) { "P8: honest world decided ${path.status}" }
        val v = d.verdict
        if (listedIds.isEmpty()) {
            ensure((v is Verdict.Rejected) == input.revoked) { "P8: verdict $v" }
            if (v is Verdict.Rejected) ensure(v.rejectingRule == Rule.REVOKED) { "P8: ${v.rejectingRule}" }
        } else {
            ensure((Rule.REVOKED in v.firedRules) == input.revoked) { "P8: REVOKED against the CRLite stub: $v" }
            val onecrl = Rule.ONECRL in v.firedRules
            val spent = d.decision.detail.rewalkEnd == RewalkEnd.BUDGET
            val expected = reference.walkClean(world.presented).isEmpty()
            ensure(
                onecrl == expected || (spent && onecrl),
            ) { "P8: ONECRL $onecrl, the reference's aggregation $expected" }
            val rejecting =
                Rule.PRECEDENCE.filter {
                    (it == Rule.REVOKED && input.revoked) || (it == Rule.ONECRL && onecrl)
                }
            ensure((v is Verdict.Rejected) == rejecting.isNotEmpty()) { "P8: verdict $v, rejecting $rejecting" }
            if (v is Verdict.Rejected) {
                ensure(
                    v.rejectingRule == rejecting.first(),
                ) { "P8: rule ${v.rejectingRule}, want ${rejecting.first()}" }
            }
        }
    }

    /**
     * P8 with `Preload` (B149; its verdict clause as [honestAccepted] reads it in a listed world): without `retired` the honest intermediate is a preload candidate and the
     * world decides as the unmutated one; with `retired` the only path ends at the retired copy, `Found` with terminal
     * `PRELOAD` and `PathStatus.FOUND`, keyed by the honest key, so rejected exactly when it is revoked.
     */
    private fun preloaded(
        walk: Walk,
        d: Decided,
    ) {
        val applied = world.mutations
        if (!applied.all { it is NameEncoding || it is Preload }) return
        val retired = applied.any { it is Preload && it.retired }
        honestAccepted(walk, d)
        val want = if (retired) TerminalKind.PRELOAD else TerminalKind.ANCHOR
        ensure((walk as Walk.Found).path.terminal == want) { "P8: Preload(retired=$retired) walked ${walk.path}" }
        ensure(d.decision.detail.terminalKind == want) { "P8: Preload decided ${d.decision.detail.terminalKind}" }
    }

    /**
     * P8 with `AlgMismatch`, which makes its certificate not strict DER (§9.2): on the leaf it is `NOT_DER` at step 3; on
     * an intermediate the walker skips it and the only path left runs through it, so `NOT_DER` after step 6. With a
     * dropped or unsupported certificate too, whether such a path remains depends on which; the walk still finds none.
     */
    private fun p8NotDer(
        walk: Walk,
        d: Decided,
        applied: List<dev.revokt.testing.Mutation>,
        small: Boolean,
    ) {
        if (!leafStrict) return rejectedNotDer(d)
        ensure(walk is Walk.NotFound) { "P8: AlgMismatch on an intermediate $walk" }
        if (applied.all { it is NameEncoding || it is AlgMismatch }) return rejectedNotDer(d)
        val allowed =
            if (small) {
                setOf(PathStatus.NOT_DER, PathStatus.NO_ISSUER)
            } else {
                setOf(PathStatus.NOT_DER, PathStatus.PATH_BUDGET_EXCEEDED)
            }
        val status = d.decision.path.status
        ensure(status in allowed) { "P8: AlgMismatch with other world mutations decided $status" }
    }

    /** P8's strict-DER clause: `NOT_DER`, rejected under `DEFAULT` whatever the honest key's CRLite answer. */
    private fun rejectedNotDer(d: Decided) {
        ensure(d.decision.path.status == PathStatus.NOT_DER) { "P8: not strict DER, decided ${d.decision.path.status}" }
        ensure(d.verdict is Verdict.Rejected && d.verdict.rejectingRule == Rule.NOT_DER) { "P8: verdict ${d.verdict}" }
    }

    /** A2: `NO_ISSUER(reason)` within `FALLBACK_MAX_PRESENTED`, `PATH_BUDGET_EXCEEDED(FALLBACK_LIMIT)` above it. */
    private fun notFound(
        path: Finding.Path,
        small: Boolean,
        reason: PathReason,
    ) {
        val (status, want) =
            if (small) PathStatus.NO_ISSUER to reason else PathStatus.PATH_BUDGET_EXCEEDED to PathReason.FALLBACK_LIMIT
        ensure(
            path.status == status && path.reason == want,
        ) { "P8: ${path.status}(${path.reason}), want $status($want)" }
    }

    /** P3: attacker mutations never improve the honest world's verdict. */
    private fun p3(
        walk: Walk,
        d: Decided,
    ): P3 {
        if (world.mutations.none { it is AttackerMutation }) return P3.NONE
        if (leafCertified) return P3.LEAF_CERTIFIED
        // B149: with something listed, an anchor-certified CA for any child can build a clean path around a listed
        // certificate (§10 residual 15), so both clauses are lifted.
        if (listedIds.isNotEmpty() && certified.isNotEmpty()) return P3.LISTED_CERTIFIED
        val honest = honestWorld
        ensure(honest.honestKey == world.honestKey) { "P3: the honest world has another honest key" }
        ensure(honest.anchors.map { it.toList() } == world.anchors.map { it.toList() }) { "P3: other anchors" }
        ensure(honest.preload.map { it.toList() } == world.preload.map { it.toList() }) { "P3: another preload set" }
        val honestSym = SymVerifier(honest.ok, honest.unsupported)
        val honestWalk = walk(honest.presented, honestSym)
        // A1: an anchor-certified CA supplied the path a world mutation removed. The walk found the honest key (P2), so
        // the verdict follows its CRLite answer, whatever the honest world's was.
        // A leaf that is not strict DER stops at decision step 3 (NOT_DER) before any walk: no bridge decides it.
        // So does an honest PRELOAD-only walk that step 6's strict-DER exit (B171) left without a path.
        val honestRef = ReferenceWalker(honest.anchors, honestSym, preload = honest.preload, listed = ::isListed)
        val h = evaluate(honest, honestSym, honestRef)
        val status = h.decision.path.status
        val pathless =
            honestWalk is Walk.NotFound ||
                (honestWalk is Walk.Found && honestExit(honestWalk, honest, honestSym, honestRef, status))
        val bridged = certified.isNotEmpty() && pathless && d.decision.path.status == PathStatus.FOUND
        if (leafStrict && bridged) {
            bridgedVerdict(d.verdict)
            return P3.BRIDGED
        }
        if (leafStrict && notDerBridge(d, honest, honestRef)) return P3.NOT_DER_BRIDGED
        neverImproved(walk, h, d)
        return P3.CHECKED
    }

    /** Over the certified bridge the verdict is the honest key's CRLite answer. */
    private fun bridgedVerdict(v: Verdict) =
        ensure(
            (v is Verdict.Rejected) == input.revoked && (v !is Verdict.Rejected || v.rejectingRule == Rule.REVOKED),
        ) {
            "P3: the certified bridge decided $v"
        }

    /**
     * Whether the honest world's `PRELOAD` walk is one step 6's strict-DER exit (B171) must leave without a path, and did
     * ([status]): its second walk reaches an anchor, as the reference does, or spends its budget. An exit it must not
     * take is no bridge, so P3 compares the verdicts.
     */
    private fun honestExit(
        walk: Walk.Found,
        honest: World,
        sym: SignatureVerifier,
        ref: ReferenceWalker,
        status: PathStatus,
    ): Boolean {
        if (walk.path.terminal != TerminalKind.PRELOAD) return false
        val second = secondWalk(honest.presented, sym)
        return stepSixExit(status, second) { ref.walkAnyDer(honest.presented).isNotEmpty() }
    }

    /**
     * Whether an anchor-certified CA gave the mutated world an anchor path that runs through a certificate not strict DER
     * where the honest world has none of any DER: step 6 rejects it with `NOT_DER` (§5.1), whatever the honest verdict.
     * Its second walk must reach the anchor too: one that spends its budget is `PATH_BUDGET_EXCEEDED`, not `NOT_DER`.
     */
    private fun notDerBridge(
        d: Decided,
        honest: World,
        honestRef: ReferenceWalker,
    ): Boolean =
        certified.isNotEmpty() &&
            d.decision.path.status == PathStatus.NOT_DER &&
            d.verdict is Verdict.Rejected &&
            d.verdict.rejectingRule == Rule.NOT_DER &&
            stepSixExit(PathStatus.NOT_DER, secondWalk()) { reference.walkAnyDer(world.presented).isNotEmpty() } &&
            honestRef.walkAnyDerByName(honest.presented).isEmpty()

    /** P3's two clauses on the honest world's decision [h] and the mutated world's [d]. */
    private fun neverImproved(
        walk: Walk,
        h: Decided,
        d: Decided,
    ) {
        val hv = h.verdict
        val mv = d.verdict
        if (hv is Verdict.Rejected) {
            ensure(mv is Verdict.Rejected && mv.rejectingRule in P3_REJECTIONS) { "P3: honest $hv, mutated $mv" }
        }
        // From 0.4 a re-walk that spends a budget in either world is a limit too.
        val limit =
            walk is Walk.Budget ||
                h.decision.path.status == PathStatus.PATH_BUDGET_EXCEEDED ||
                d.decision.path.status == PathStatus.PATH_BUDGET_EXCEEDED ||
                h.decision.detail.rewalkEnd == RewalkEnd.BUDGET ||
                d.decision.detail.rewalkEnd == RewalkEnd.BUDGET
        if (!limit && !rewrittenNotDer(mv)) {
            ensure((mv is Verdict.Rejected) == (hv is Verdict.Rejected) && mv.rejectingRule == hv.rejectingRule) {
                "P3: honest $hv, mutated $mv with no limit hit"
            }
        }
    }

    /**
     * Whether [mv] is a `NOT_DER` rejection under a rewrite of an honest certificate's unsigned envelope (`ReEncode`
     * replacing it): a rejection, never an improvement, which a network attacker could cause by dropping the
     * connection anyway, so P3's equality does not bind it.
     */
    private fun rewrittenNotDer(mv: Verdict): Boolean =
        world.mutations.any { it is ReEncode && it.replace } && mv is Verdict.Rejected &&
            mv.rejectingRule == Rule.NOT_DER
}

/** Whether [status] is the exit step 6 must take after a `PRELOAD` walk whose [second] walk ended so (B171). */
internal fun stepSixExit(
    status: PathStatus,
    second: Walk,
    referenceAnchored: () -> Boolean,
): Boolean =
    when (status) {
        PathStatus.PATH_BUDGET_EXCEEDED -> {
            second is Walk.Budget
        }

        PathStatus.NOT_DER -> {
            (second as? Walk.Found)?.path?.terminal == TerminalKind.ANCHOR && referenceAnchored()
        }

        else -> {
            false
        }
    }

/** The rules a mutated `Rejected` may carry when the honest world rejects (P3); `ONECRL` from 0.4. */
private val P3_REJECTIONS = setOf(Rule.REVOKED, Rule.PATH_BUDGET_EXCEEDED, Rule.NOT_DER, Rule.ONECRL)

/** Mixed into the seed to draw `listed`, so the draw is not the generator's own sequence. */
private const val LISTED_SALT: Long = 0x6c69_7374_6564L

/** A certificate's issuer Name and serial as encoded, OneCRL's issuer-and-serial key; null when it fails. */
private fun issuerAndSerial(der: ByteArray): Pair<ByteString, ByteString>? {
    val parsed = CertificateParser.parse(der) as? CertificateParse.Parsed ?: return null
    return parsed.certificate.rawIssuer().toByteString() to parsed.certificate.rawSerial().toByteString()
}

private fun throwable(kind: ThrowKind): Throwable =
    when (kind) {
        ThrowKind.NONE -> error("no throw")
        ThrowKind.RUNTIME -> IllegalStateException("walker fuzz: the verifier throws")
        ThrowKind.IO -> IOException("walker fuzz: the verifier throws")
        ThrowKind.ASSERTION -> AssertionError("walker fuzz: the verifier throws")
        ThrowKind.STACK_OVERFLOW -> StackOverflowError("walker fuzz: the verifier throws")
        ThrowKind.INTERRUPTED -> InterruptedException("walker fuzz: the verifier throws")
    }

/** The reference's keys (§9.1): anchor-terminal paths, by any relation and by name, and (B149) preload-terminal. */
private class Reference(
    val keys: Set<String>,
    val byName: Set<String>,
    val preloadKeys: Set<String>,
    val preloadByName: Set<String>,
)

private class Decided(
    val verdict: Verdict,
    val decision: PathDecision,
    val fallbackCalls: Int,
)
