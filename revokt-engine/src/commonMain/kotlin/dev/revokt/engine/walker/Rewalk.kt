// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.Finding
import dev.revokt.TerminalKind
import dev.revokt.engine.parse.ParsedCertificate

/**
 * Decision step 5's walk again, for step 8's re-walk (onecrl.md §4 "The re-walk", spec §4 "Path aggregation"), as the
 * decision that found the first path hands it on: over the same [candidates], leaf first (read only now on a `PLATFORM`
 * chain, where no walk ran), the same [index] and [context], sharing the first walk's verification [memo]. It lives as
 * long as its decision, inside one evaluation (B164).
 *
 * [run] yields every sound path in candidate order, the first walk's included, in date or not, under fresh
 * `MAX_EXPLORED` and comparison budgets ([enumerate]), and stops at the first clean `ANCHOR`-terminal path, as each
 * reference stops at its first valid one; when [afterPreload] (the first walk's path is `PRELOAD`: it explored every
 * candidate and reached no anchor, so no `ANCHOR` path exists) it stops at the first clean `PRELOAD` path instead
 * (B150). It ends otherwise when the candidates run out or a budget is spent.
 */
@Suppress("LongParameterList") // The first walk's inputs and its memo.
internal class Rewalk(
    private val candidates: () -> List<Cert>,
    private val presentedReads: () -> PresentedReads,
    private val index: CandidateIndex,
    private val context: DecideContext,
    private val memo: VerificationMemo,
    /** What the platform says of a path found here (spec §4.1 "On Android"); null where it names no path. */
    val question: PlatformQuestion?,
    val afterPreload: Boolean,
) {
    /** The kind of path a walk here ends at. */
    val stopsAt: TerminalKind get() = if (afterPreload) TerminalKind.PRELOAD else TerminalKind.ANCHOR

    /**
     * The re-walk: [clean] tests each path as it completes with L1 and L2 and answers whether it is clean, which one
     * not in date never is. A path that is not clean, or clean but not of the kind it stops at, never ends it.
     */
    fun run(clean: (WalkPath) -> Boolean): Enumerated =
        enumerate(
            candidates(),
            index,
            context.verifier,
            context.probe,
            context.crossCallMemo,
            context.requiredEku,
            memo,
        ) { path ->
            // Every path is tested, the ones it does not stop at included: their hits are findings. After a PRELOAD
            // first walk no ANCHOR path exists, so the kind it stops at is PRELOAD.
            clean(path) && path.terminal == stopsAt
        }

    /** Whether [path] is in date at the evaluation's clock read ([WalkPath.inDate]). */
    fun inDate(path: WalkPath): Boolean = path.inDate(context.nowMillis)

    /**
     * After a `PRELOAD`-only first walk, or when the reported path is not in date ([inDate] false), the paths the chain
     * has when the certificates that are not strict DER are not skipped (onecrl.md §4 "Certificates that are not strict
     * DER", B177, B181): [clean] tests each as [run]'s does, and the first clean one of the kind [run] stops at ends it.
     * Null when the reported path ends at an anchor and is in date, or when every candidate is strict DER, so [run]'s
     * paths are all there are.
     */
    fun anyDer(
        inDate: Boolean,
        clean: (WalkPath) -> Boolean,
    ): Enumerated? {
        if (!afterPreload && inDate) return null
        val certs = candidates()
        if (certs.all { it.strictDer } && !index.hasNotStrictDer) return null
        return enumerate(
            certs,
            index,
            context.verifier,
            context.probe,
            context.crossCallMemo,
            context.requiredEku,
            memo,
            strictDer = false,
        ) { path -> clean(path) && path.terminal == stopsAt }
    }

    /**
     * What the decision has read of the presented chain so far, the re-walk's own reads included: on a `PLATFORM`
     * chain the re-walk is the first to read the presented issuers, so their parses, `AlgorithmIdMismatch` findings and
     * drops join the decision only after it.
     */
    fun reads(): PresentedReads = presentedReads()
}

/**
 * The decision's reads of the presented chain at one moment: [dropped] (`candidatesDropped`), [parses] in presented
 * order (null where none) and the decision's [findings], each parse's `AlgorithmIdMismatch` once.
 */
internal class PresentedReads(
    val dropped: Int,
    val parses: List<ParsedCertificate?>,
    val findings: List<Finding>,
)
