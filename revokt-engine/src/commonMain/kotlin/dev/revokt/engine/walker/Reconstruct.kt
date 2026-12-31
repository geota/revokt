// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.Finding
import dev.revokt.NoIssuerReason
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.SignatureVerifier
import dev.revokt.TerminalKind
import dev.revokt.VerifyResult
import dev.revokt.WalkStats
import dev.revokt.verify.verifyClassified
import okio.ByteString

/**
 * Spec §5.1 `reconstruct`: the first sound path from the leaf, `presented[0]`, to an anchor of [index], depth first,
 * under one work budget, as webpki's `build_chain` and mozilla::pkix's `BuildForward` search. The comments name the
 * rules it implements.
 *
 * - **Candidates** of a node are [CandidateIndex.related]'s, in its order at every depth: the store's anchors, then the
 *   presented certificates by index, then (M2) the preload certificates. A store anchor that issues a node is therefore
 *   always tried first, whatever the server presents. No other certificate is a candidate.
 * - **Strict DER:** a candidate that is not strict DER ([Cert.strictDer], §9.2) is skipped like an unparseable one,
 *   before any work is charged, as webpki's `Cert::from_der` and mozilla::pkix's `BackCert::Init` fail it before the
 *   name test (webpki `verify_cert.rs` 112-113, pkix `pkixbuild.cpp` 141-146), unless [strictDer] is false: decide's
 *   second walk, which asks only whether a path through such a certificate exists (decision step 6).
 * - **Loops:** a candidate whose raw subject and raw SPKI equal those of a certificate on the path, the leaf and the
 *   node included, is skipped like a certificate already on the path, before any work is charged (RFC 4158 §5.2, as
 *   webpki and mozilla::pkix compare).
 * - **The budget** ([WalkBudget]): every other candidate is one exploration, charged before anything is checked;
 *   [RevoktLimits.MAX_EXPLORED] explorations, and [NameConstraints.MAX_COMPARISONS] name-constraint comparisons, per
 *   walk. Spending either aborts the whole walk with [Walk.Budget]; `MAX_DEPTH` is a local dead end.
 * - A candidate that is not an anchor must be able to issue ([IssuerProfile.mayIssue]): a CA (basicConstraints
 *   `cA = TRUE`, #225), within its `pathLenConstraint`, with `keyCertSign` when it has keyUsage, and listing
 *   [requiredEku] when it has extKeyUsage (#237), as webpki and mozilla::pkix require of every issuer. One that cannot
 *   is a dead end before its link is verified, as pkix runs the issuer's checks before `VerifySignedData`; its own
 *   signature OID is still counted. At the leaf it leaves `ALL_CANDIDATES_INVALID` possible: no issuer verified.
 * - A link is trusted only when [verifier] answers `VERIFIED`. Each (child, candidate key) pair is verified once per
 *   walk (the per-walk memo), and a `VERIFIED` pair once per [crossCallMemo] lifetime; a memo hit costs an exploration
 *   but no verification. A verifier throw is `INVALID` plus a `Finding.VerifierError` with the child's signature OID;
 *   only a fatal error (§5.5, [isFatal]) propagates, so the walk never throws otherwise.
 * - **The first sound path ends the walk**, at every depth, the leaf included, as both references stop: [Walk.Found]
 *   carries that one path and its leaf-issuer key. A [Walk.Budget] therefore never carries a path.
 * - **Preload terminals** (M2, §7.4 "The walk"): a candidate whose bytes are a preload certificate's
 *   ([CandidateIndex.isPreloadBytes]) and whose link verifies is continued from, as any other issuer is; when that
 *   search ends with no anchor, the path to it is recorded as a `PRELOAD` path, the first recorded only (B143: searches
 *   end deepest first, so of nested preload certificates the path to the one nearest the root is kept). An `ANCHOR`
 *   path or the spent budget drops it, and a walk that ends with no anchor returns it as [Walk.Found] with terminal
 *   [TerminalKind.PRELOAD], so decision step 6 runs before step 7. Every candidate whose link verifies has passed the
 *   issuer rules, so the kept path's members below the leaf may all issue.
 * - `unsupportedOids` follows mozilla::pkix's issuer-independent check (CheckIssuerIndependentProperties, run before
 *   the link's VerifySignedData): every explored candidate that is not an anchor adds its own signature OID when [probe]
 *   lists it, whether or not it verifies the child. The leaf's own OID is deferred, as pkix defers an end-entity
 *   error: it counts only when a candidate was explored at the leaf, so a leaf with no candidate stays `NO_CANDIDATE`.
 *   A candidate's key or curve OID never counts, and an `UNSUPPORTED` link is never trusted (§5.1 soundness). The OIDs
 *   are recorded on every outcome: on a `Found` walk they are diagnostics only (`UnsupportedAlgorithm(outcomeDepended =
 *   false)`), which is expected, since a server can add such a candidate on a dead branch (fixture (n)).
 *
 * [presented] must not be empty (decision step 3 parsed the leaf); it is read, never changed.
 */
@Suppress("LongParameterList") // The walk's inputs, then the decision's options and the memo the re-walk shares.
internal fun reconstruct(
    presented: List<Cert>,
    index: CandidateIndex,
    verifier: SignatureVerifier,
    probe: Set<String>,
    crossCallMemo: LruMap<Pair<ByteString, ByteString>, VerifyResult>,
    requiredEku: RequiredEku = RequiredEku.SERVER_AUTH,
    strictDer: Boolean = true,
    memo: VerificationMemo = HashMap(),
): Walk {
    require(presented.isNotEmpty()) { "reconstruct needs the leaf: the presented chain is empty" }
    return Reconstruction(presented, index, verifier, probe, crossCallMemo, requiredEku, strictDer, memo).run()
}

/** One walk's verification memo: (child bytesHash, candidate spkiHash) → result. The re-walk shares the first walk's. */
internal typealias VerificationMemo = HashMap<Pair<ByteString, ByteString>, VerifyResult>

/** How the re-walk ended (onecrl.md §4 `rewalkEnd`): [COMPLETE] when its candidates ran out or it stopped at a clean path, [BUDGET] when it spent a budget. */
internal enum class RewalkEnd { COMPLETE, BUDGET }

/** One re-walk: how it [end]ed and its own counters ([stats]), under its fresh budgets (§9.1 P5). */
internal class Enumerated(
    val end: RewalkEnd,
    val stats: WalkStats,
)

/**
 * The re-walk's enumeration (onecrl.md §4 "The re-walk"): [reconstruct]'s search over the same candidates, in the same
 * order, under fresh `MAX_EXPLORED` and comparison budgets and sharing the first walk's [memo], that does not stop at a
 * path. [visit] gets every sound path as it completes, in candidate order, and ends the walk by answering true.
 *
 * - An `ANCHOR` path completes when its anchor's link verifies; the search then goes on to the next candidate.
 * - A `PRELOAD` path is the path to a preload certificate whose link verified and through which no path at all was
 *   yielded: as the first walk keeps the one nearest the root (B143), a shorter path is never yielded beside a longer one
 *   through the same preload certificate, so a listed certificate above it cannot be cut off to make a clean path (B170).
 *
 * With [strictDer] false it does not skip candidates that are not strict DER, as decide's second walk (B177).
 *
 * Its findings and counters are not reported: the decision keeps the first walk's.
 */
@Suppress("LongParameterList") // reconstruct's inputs, then the memo and the visitor.
internal fun enumerate(
    presented: List<Cert>,
    index: CandidateIndex,
    verifier: SignatureVerifier,
    probe: Set<String>,
    crossCallMemo: LruMap<Pair<ByteString, ByteString>, VerifyResult>,
    requiredEku: RequiredEku,
    memo: VerificationMemo,
    strictDer: Boolean = true,
    visit: (WalkPath) -> Boolean,
): Enumerated {
    val walk = Reconstruction(presented, index, verifier, probe, crossCallMemo, requiredEku, strictDer, memo, visit)
    return walk.enumerate()
}

/**
 * One walk's work budget (spec §5.1 limits), as webpki's `Budget`: [explore] charges one exploration against
 * [RevoktLimits.MAX_EXPLORED], and [comparisons] charges one name-constraint comparison against
 * [NameConstraints.MAX_COMPARISONS], a separate unit, as in webpki. A false answer means the walk is spent.
 */
private class WalkBudget {
    var explored = 0
        private set
    private var compared = 0

    /** Charges one exploration; false, charging nothing, when `MAX_EXPLORED` were already charged. */
    fun explore(): Boolean = if (explored >= RevoktLimits.MAX_EXPLORED) false else true.also { explored++ }

    val comparisons =
        ComparisonBudget {
            if (compared >= NameConstraints.MAX_COMPARISONS) false else true.also { compared++ }
        }

    /** The checks made, each with the comparisons it charged. */
    private val made = HashMap<NamesChecked, Pair<NameConstraints.Result, Int>>()

    /**
     * The answer of [check], made once for one [what] and charged each time as if it were made again. Every path that
     * reaches a candidate asks about the same certificates below it, and a server can build a hundred such paths.
     */
    fun checked(
        what: NamesChecked,
        check: () -> NameConstraints.Result,
    ): NameConstraints.Result {
        val (result, cost) =
            made[what] ?: run {
                val before = compared
                val first = check()
                // A spent budget ends the walk, so its answer is never asked for again.
                made[what] = first to compared - before
                return first
            }
        if (compared + cost > NameConstraints.MAX_COMPARISONS) return NameConstraints.Result.EXHAUSTED
        compared += cost
        return result
    }
}

/** One check of [candidate]'s nameConstraints, by bytes hash, on the names of [below], with its CN-ID when [commonName]. */
private data class NamesChecked(
    val candidate: ByteString,
    val below: ByteString,
    val commonName: Boolean,
)

/** A node's search result: [Path] is the first sound path through it, or the path the re-walk's visitor stopped at. */
private sealed interface Step {
    class Path(
        val certs: List<Cert>,
    ) : Step

    /** No sound path through the node, within the depth bound. */
    data object DeadEnd : Step

    /** The budget is spent: the whole walk ends. */
    data object Spent : Step
}

/** One walk's state: the leaf-level flags, the budget, the memo and what was recorded. */
private class Reconstruction(
    private val presented: List<Cert>,
    private val index: CandidateIndex,
    private val verifier: SignatureVerifier,
    private val probe: Set<String>,
    private val crossCallMemo: LruMap<Pair<ByteString, ByteString>, VerifyResult>,
    private val requiredEku: RequiredEku,
    private val strictDer: Boolean,
    /** (child bytesHash, candidate spkiHash) → result; the re-walk's is the first walk's. */
    private val memo: VerificationMemo,
    /** The re-walk's visitor ([enumerate]); null for a walk that ends at its first path. */
    private val visit: ((WalkPath) -> Boolean)? = null,
) {
    private val budget = WalkBudget()
    private val unsupported = LinkedHashSet<String>()
    private val findings = ArrayList<Finding>()
    private var verifications = 0

    // The leaf-level flags decide the NoIssuerReason; deeper nodes never change it.
    private var relatedAtLeaf = false
    private var verifiedAtLeaf = false

    /** The first `PRELOAD` path recorded, leaf first (M2, §7.4 "The walk", B143). */
    private var preloadPath: List<Cert>? = null

    /** The paths [visit] was given so far. */
    private var yielded = 0

    @OptIn(RevoktInternalApi::class)
    fun run(): Walk {
        val leaf = presented[0]
        val step = walk(listOf(leaf), setOf(leaf.bytesHash))
        val stats = WalkStats(verifications, budget.explored)
        return when (step) {
            // Every path found here has at least two certificates; the anchor leaf is decision step 2.
            is Step.Path -> {
                val path = WalkPath(step.certs, TerminalKind.ANCHOR)
                Walk.Found(path, step.certs[1].spkiHash, unsupported, findings, stats)
            }

            // No anchor: a recorded preload path is the walk's one path, a terminal of last resort.
            Step.DeadEnd -> {
                preloadPath?.let {
                    Walk.Found(
                        WalkPath(it, TerminalKind.PRELOAD),
                        it[1].spkiHash,
                        unsupported,
                        findings,
                        stats,
                    )
                }
                    ?: Walk.NotFound(reason(), unsupported, findings, stats)
            }

            Step.Spent -> {
                Walk.Budget(unsupported, findings, stats)
            }
        }
    }

    /** The re-walk ([enumerate]): `BUDGET` when it spent a budget, `COMPLETE` when it ran out of candidates or was stopped. */
    fun enumerate(): Enumerated {
        val leaf = presented[0]
        val spent = walk(listOf(leaf), setOf(leaf.bytesHash)) == Step.Spent
        return Enumerated(
            if (spent) RewalkEnd.BUDGET else RewalkEnd.COMPLETE,
            WalkStats(verifications, budget.explored),
        )
    }

    /** Gives [certs] to the re-walk's visitor: [Step.Path] when it ends the walk there, else [Step.DeadEnd] to go on. */
    private fun yieldPath(
        visit: (WalkPath) -> Boolean,
        certs: List<Cert>,
        terminal: TerminalKind,
    ): Step {
        yielded++
        return if (visit(WalkPath(certs, terminal))) Step.Path(certs) else Step.DeadEnd
    }

    private fun reason(): NoIssuerReason =
        when {
            !relatedAtLeaf -> NoIssuerReason.NO_CANDIDATE
            !verifiedAtLeaf -> NoIssuerReason.ALL_CANDIDATES_INVALID
            else -> NoIssuerReason.UNANCHORED
        }

    /** Adds [c]'s own signature OID to `unsupportedOids` when the probe lists it; a key or curve OID never counts. */
    private fun countOwn(c: Cert) {
        if (c.tbsSigOid in probe) unsupported += c.tbsSigOid
    }

    /** The memoised verification of [child] under [candidate]'s key. */
    private fun verifyOnce(
        child: Cert,
        candidate: Cert,
    ): VerifyResult {
        val key = child.bytesHash to candidate.spkiHash
        memo[key]?.let { return it }
        // A cross-call hit is kept in this evaluation's memo too, so the re-walk sees the first walk's answer even after
        // the shared memo evicts it.
        crossCallMemo[key]?.let {
            memo[key] = it
            return it
        }
        verifications++
        val classified = verifier.verifyClassified(child.tbsSigAlg, candidate.spki, child.tbs, child.sig)
        classified.error?.let { findings += Finding.VerifierError.of(child.tbsSigOid, it) }
        memo[key] = classified.result
        if (classified.result == VerifyResult.VERIFIED) crossCallMemo.put(key, VerifyResult.VERIFIED)
        return classified.result
    }

    /**
     * The first sound path through the last certificate of [path] (leaf first, every link verified); [seen] is its
     * certificates' bytes hashes. A path of more than `MAX_DEPTH` certificates is a dead end, not exhaustion.
     */
    private fun walk(
        path: List<Cert>,
        seen: Set<ByteString>,
    ): Step {
        if (path.size > RevoktLimits.MAX_DEPTH) return Step.DeadEnd
        val child = path.last()
        val isLeaf = path.size == 1
        // The candidate sequence reads `presented` and `seen` lazily; neither is changed while it is iterated. A loop
        // is filtered out like a certificate on the path: never related at the leaf, never charged.
        // A candidate that is not strict DER is skipped the same way, before it is counted or charged.
        val candidates = index.related(presented, child, seen).filter { !strictDer || it.strictDer }
        for (candidate in candidates.filterNot { loops(it, path) }) {
            if (isLeaf) relatedAtLeaf = true
            if (!budget.explore()) return Step.Spent
            val step = explore(candidate, path, seen, isLeaf)
            if (step != Step.DeadEnd) return step
        }
        return Step.DeadEnd
    }

    /** [candidate] has the raw subject and raw SPKI of a certificate on [path] (RFC 4158 §5.2's loop). */
    private fun loops(
        candidate: Cert,
        path: List<Cert>,
    ): Boolean = path.any { it.subjectRaw.contentEquals(candidate.subjectRaw) && it.spki.contentEquals(candidate.spki) }

    /**
     * Decision step 6's issuer-independent check, in Firefox's order: a candidate that is not an anchor counts its own
     * signature OID before its link is verified, whether or not it verifies the child (CheckIssuerIndependentProperties
     * runs before VerifySignedData). The leaf's own OID is deferred, as pkix defers an end-entity error: it counts only
     * once a candidate, an issuer, was found for it.
     */
    private fun countIssuerIndependent(
        child: Cert,
        candidate: Cert,
        isLeaf: Boolean,
    ) {
        if (isLeaf) countOwn(child)
        if (!index.isAnchorBytes(candidate)) countOwn(candidate)
    }

    /**
     * [candidate]'s nameConstraints checked against every certificate on [path], the leaf first, whose CN-ID counts in
     * a serverAuth request.
     */
    private fun constrains(
        candidate: Cert,
        path: List<Cert>,
    ): NameConstraints.Result {
        val nc = candidate.nameConstraints ?: return NameConstraints.Result.CONFORMS
        for ((i, below) in path.withIndex()) {
            val commonName = i == 0 && requiredEku == RequiredEku.SERVER_AUTH
            val r =
                budget.checked(NamesChecked(candidate.bytesHash, below.bytesHash, commonName)) {
                    val names = if (commonName) below.presentedNamesAsServerLeaf else below.presentedNames
                    nc.check(names, budget.comparisons)
                }
            if (r != NameConstraints.Result.CONFORMS) return r
        }
        return NameConstraints.Result.CONFORMS
    }

    /** One charged exploration of [candidate] as the issuer of [path]'s last certificate. */
    private fun explore(
        candidate: Cert,
        path: List<Cert>,
        seen: Set<ByteString>,
        isLeaf: Boolean,
    ): Step {
        val child = path.last()
        countIssuerIndependent(child, candidate, isLeaf)
        val anchor = index.isAnchorBytes(candidate)
        // The issuer rules (#225, #237), checked before the link as pkix checks them: the candidate would sit at path
        // index path.size, with path.size - 1 CAs between it and the leaf.
        if (!anchor && !candidate.issuer.mayIssue(path.size - 1, requiredEku)) return Step.DeadEnd
        // Its nameConstraints, an anchor's included, bind every certificate below it (webpki, pkix); a walk that spends
        // the comparison budget ends as any other exhaustion does.
        when (constrains(candidate, path)) {
            NameConstraints.Result.CONFORMS -> Unit
            NameConstraints.Result.VIOLATION -> return Step.DeadEnd
            NameConstraints.Result.EXHAUSTED -> return Step.Spent
        }
        if (verifyOnce(child, candidate) != VerifyResult.VERIFIED) return Step.DeadEnd
        if (isLeaf) verifiedAtLeaf = true
        val through = path + candidate
        if (anchor) return if (visit == null) Step.Path(through) else yieldPath(visit, through, TerminalKind.ANCHOR)
        return through(candidate, through, seen)
    }

    /**
     * The search through [candidate], an issuer whose link verified and that is no anchor, at the end of [through].
     * A preload candidate is no terminal while an anchor may be reached through it: the walk continues from it, and when
     * that search ends with no anchor the path to it is recorded, the first recorded only (B143), so of nested preload
     * certificates the one nearest the root ends it. The re-walk yields it when nothing was yielded through it.
     */
    private fun through(
        candidate: Cert,
        through: List<Cert>,
        seen: Set<ByteString>,
    ): Step {
        val before = yielded
        val step = walk(through, seen + candidate.bytesHash)
        if (step != Step.DeadEnd || !index.isPreloadBytes(candidate)) return step
        visit?.let { return if (yielded == before) yieldPath(it, through, TerminalKind.PRELOAD) else step }
        if (preloadPath == null) preloadPath = through
        return step
    }
}
