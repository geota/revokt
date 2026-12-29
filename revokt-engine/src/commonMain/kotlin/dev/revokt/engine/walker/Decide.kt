// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.walker

import dev.revokt.AnchorSnapshot
import dev.revokt.ChainSource
import dev.revokt.CrliteSct
import dev.revokt.DerClause
import dev.revokt.FallbackReason
import dev.revokt.Finding
import dev.revokt.KeyabilityClause
import dev.revokt.Layer
import dev.revokt.NoIssuerReason
import dev.revokt.ParseReason
import dev.revokt.PathBuilderFallback
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktTestingApi
import dev.revokt.SignatureVerifier
import dev.revokt.TerminalKind
import dev.revokt.VerifyResult
import dev.revokt.WalkStats
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.StrictDer
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * What decision steps 1 to 6 hand to `evaluate`, steps 7 and 8 (spec §5.1 decision list): [path] is the
 * `Finding.Path` and [detail] the rest of how it was reached, for the evaluation's `DEBUG` line; [issuerKeys] are its `issuerSpkiSha256s`, the distinct leaf-issuer keys step 7 queries (walker keys
 * in candidate order, then the fallback key if new); [serial] and [scts] are the leaf's, null and empty when the leaf
 * is `PARSE_FAILED`, which is never queried; [findings] are the parse, walk and step-6 findings. [parses] holds the
 * parse of each presented certificate, in presented order, null where the parser rejected it or decide never read it,
 * so an exemption's `PresentedChain` (#133) parses nothing twice. [reportedPath] is the reported path's certificates,
 * leaf → terminal, as this evaluation holds them for the L1/L2 layer (onecrl.md §4 "Where it runs"): the walk's
 * [Cert]s, or the [MatchKeys] of a `PLATFORM` or fallback path's own certificates, which may be neither presented
 * nor anchors; null at a position decide could not parse, and empty when there is no reported path. [rewalk] is
 * step 5's walk again for step 8's re-walk (onecrl.md §4), on a decision whose path a walk or the platform found, and
 * null wherever the re-walk never runs (a fallback path, a verified path, step 2's anchor leaf, no path). [unpathed] is
 * what the L1/L2 layer tests instead on a `NO_ISSUER` or `PARSE_FAILED` decision with no path, or a chain cut at
 * step 3 behind a leaf the parser rejects, or beside a path that is not in date, and null on any other. [inDate] is
 * whether [reportedPath] is in date (onecrl.md §4 "In date"): only a walk's path can fail it, since the platform or the
 * fallback validated any other. After a re-walk it says whether any path aggregated is in date.
 * [confirms] asks the platform about [reportedPath] (spec §4.1 "On Android"), and is null when the platform or the
 * caller verified that path, or the platform names no path. [placed] says whether the last certificate of
 * [reportedPath] is the root it ends at ([placedAsRoot]), which a condition (§4.1) and the distrust dates (§4.2) ask: a path of the walker's
 * or the fallback's always ends at an anchor of the index.
 * [setAside] is a path the platform named that was not used, since it is not strict DER, for the distrust dates.
 * [mtc]: [reportedPath] is an [mtcPath] that the platform or the caller verified, whose keys and serial are here though
 * step 7 does not ask CRLite.
 */
@Suppress("LongParameterList") // One parameter per part of the decision.
internal class PathDecision(
    val path: Finding.Path,
    val detail: PathDetail,
    val issuerKeys: List<ByteString>,
    val serial: ByteArray?,
    val scts: List<CrliteSct>,
    val findings: List<Finding>,
    val parses: List<ParsedCertificate?>,
    val reportedPath: List<PathMatchCertificate?> = emptyList(),
    val rewalk: Rewalk? = null,
    val unpathed: Unpathed<*>? = null,
    val inDate: Boolean = true,
    val mtc: Boolean = false,
    val confirms: (() -> Boolean)? = null,
    val placed: () -> Boolean = { true },
    val setAside: SetAside? = null,
)

/** A path step 4's platform verified that is not strict DER, by its failing [clause]: only its [leaf] and its [root] are held. */
internal class SetAside(
    val clause: DerClause,
    val leaf: PathMatchCertificate,
    root: () -> ParsedCertificate?,
    placed: (ParsedCertificate?) -> Boolean,
) {
    private val last by lazy(LazyThreadSafetyMode.NONE, root)

    /** The last certificate; null when it cannot be read. */
    val root: PathMatchCertificate? by lazy(LazyThreadSafetyMode.NONE) { last?.let(MatchKeys::of) }

    /** [PathDecision.placed] of it. */
    val placed: Boolean by lazy(LazyThreadSafetyMode.NONE) { placed(last) }
}

/**
 * The inputs of [decide] besides the chain and the anchor snapshot.
 *
 * - [verifier], [probe] and [crossCallMemo] are [reconstruct]'s (decision step 5); [probe] is the verifier's startup
 *   `unsupportedOids()`.
 * - [fallback] is step 6's PKIX builder, called at [nowMillis]; null when the fallback is disabled
 *   (`pkixFallback(false)`, and the walker-only harness's disabled path).
 * - [platformOnly] is step 6's `PLATFORM_ONLY` promotion of a walk `NotFound` whose fallback failed, one that met an
 *   unsupported algorithm included: on for the trust-manager bindings and `Revokt.evaluate`, which run step 1; off for
 *   the walker-only harness and `Evaluator.evaluate`, where the walker's reason is reported directly.
 * - [requiredEku] is the purpose an issuer's extKeyUsage must list when it has one (#237): `SERVER_AUTH` unless the
 *   binding checks a client certificate.
 * - [stepFour] is the platform's calls at host' (Android): decision step 4's, when host' is known, and the question
 *   about another path. Null everywhere else, so neither runs.
 */
internal class DecideContext(
    val verifier: SignatureVerifier,
    val probe: Set<String>,
    val crossCallMemo: LruMap<Pair<ByteString, ByteString>, VerifyResult>,
    val fallback: PathBuilderFallback?,
    val nowMillis: Long,
    val platformOnly: Boolean,
    val requiredEku: RequiredEku = RequiredEku.SERVER_AUTH,
    val stepFour: StepFour? = null,
)

/**
 * The platform's verified chain at a host (spec §5.1, `android.md` "Verified chain"), leaf first and anchor last, as
 * DER: of the presented chain, decision step 4's call, or of the certificates of `path`, a path revokt found, when it
 * is given ([PlatformQuestion]). Null when the platform names no path for this delegate (a plain delegate). A throw is
 * the platform's refusal.
 */
internal fun interface PlatformPaths {
    fun verified(
        host: String?,
        path: List<ByteArray>?,
    ): List<ByteArray?>?
}

/**
 * The platform's calls for one handshake: [paths] at host' [host]. Decision step 4 runs only with a host; a question
 * about another path ([PlatformQuestion]) is put with none too.
 */
internal class StepFour(
    val host: String?,
    val paths: PlatformPaths,
)

/**
 * Spec §5.1 `decide`: decision steps 1 to 6 over the presented [chain] (leaf first), for step 4 only on Android (0.3).
 * Step 1 is the caller's: [index] is the `CandidateIndex` it read once, and [snapshot] the `AnchorSnapshot` that index
 * was built from, whose id is `anchorSnapshotId` and which step 6's fallback is given.
 *
 * - **Step 2:** a leaf equal by bytes to a parsed anchor is `FOUND` with the path `[leaf]`, keyed by its own SPKI.
 * - **Step 3:** the leaf is parsed once (§5.5): over `MAX_CERT_BYTES` is `PARSE_FAILED(OVERSIZE)` (checked before the
 *   parse), not strict DER (§9.2, [StrictDer]) `NOT_DER` with its clause, before step 2 (an anchor is held to the same
 *   rule), unparseable `PARSE_FAILED(STRUCTURE)` when its TLVs are strict DER; none of these is walked,
 *   and a `PARSE_FAILED` one with certificates past the next limits ends as they say. Then more than `MAX_PRESENTED` certificates or more than
 *   `MAX_PRESENTED_BYTES` of encodings as presented ([PresentedCertificates.encodedSize], measured without parsing) is
 *   `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)` with no walk. Only then are the other certificates read and parsed; one
 *   the parser rejects, or whose read throws (anything but a fatal error), is dropped and counted in
 *   `candidatesDropped`, as webpki skips a candidate whose parse fails. A throw reading the leaf propagates, to the
 *   caller's catch boundary.
 * - **Step 3, a leaf outside the §9.2 keyability profile** (M2, B139): it goes on through steps 4 to 6, the presented
 *   cut included, as any leaf does, so step 8's L1/L2 layer tests the path found. Where any leaf's status would be
 *   `FOUND` or `NO_ISSUER` it is `PARSE_FAILED(PRODUCER_UNKEYABLE)`, the path found, if any, kept as the reported path;
 *   `PATH_BUDGET_EXCEEDED` and `NOT_DER` stay. Its `keyabilityClause` (D8) is on every such exit, and it has no
 *   leaf-issuer key, serial or SCTs: it is never queried. `producerKeyable` gates the leaf only. A leaf whose step-4
 *   path is an [mtcPath] is not gated: it is decided as any leaf, with [PathDecision.mtc] set.
 * - **Step 4** (Android, host' known, [DecideContext.stepFour]): the platform's verified path at host' is
 *   `FOUND(PLATFORM)`; on a throw the null-host retry (the §5.2 CT gap); a path that is empty, holds a null or does
 *   not start with the presented leaf's bytes counts as a throw, since its leaf-issuer key would not be the presented
 *   leaf's. A null (no verified chain for this delegate), or a retry that fails too, goes on to step 5. Its leaf-issuer
 *   key is the path's second certificate's SPKI hash, or the leaf's own for a one-certificate path (as step 2); an
 *   unparseable second certificate leaves no key, the boundary's `ENGINE_ERROR` in `evaluate`, as for a verified path.
 * - **Step 4 and strict DER:** a platform path holding a certificate that is not strict DER is not used; decide goes on to
 *   step 5 and remembers that such a path existed.
 * - **Step 5:** [reconstruct], which skips candidates that are not strict DER; a `Found` is final, except that (M2) a
 *   walk whose only path ends at a preload certificate runs step 6 first: a usable fallback path is `FOUND` with
 *   `usedFallback`, and otherwise the `PRELOAD` path is `FOUND` with terminal `PRELOAD` and `anchorSha256` null, beside
 *   step 6's one `FallbackNotUsed` (§7.4 "The walk").
 * - **The re-walk** ([Rewalk]): a decision whose path the walk or step 4 found (not a fallback path) carries step 5's
 *   walk again, sharing the first walk's verification memo, for step 8 to run when no found path is clean
 *   (onecrl.md §4).
 * - **Step 6:** on a walk `NotFound` or `Budget`, the PKIX fallback runs when it is enabled and the chain has at most
 *   `FALLBACK_MAX_PRESENTED` certificates. A `build` that returns null or throws is a failed fallback; a throw is
 *   caught, except a fatal error ([isFatal], §5.5), keeps an interrupt ([absorb]).
 *   Exactly one `FallbackNotUsed` is reported when no fallback path was evaluated. A fallback path holding a
 *   certificate that is not strict DER is a failed fallback. When no strict-DER path was found, a path through a
 *   certificate that is not strict DER (step 4's, step 6's, or a second walk's that does not skip them) makes the
 *   decision `NOT_DER`, ahead of `NO_ISSUER` and `FALLBACK_LIMIT`, as webpki and mozilla::pkix fail such a chain with
 *   the skipped candidate's error (webpki `verify_cert.rs` 761-776, pkix `pkixbuild.cpp` 95-124).
 *
 * Every exit carries `AlgorithmIdMismatch` once per certificate parsed here whose outer and TBS signature algorithms
 * differ, and every walk `UnsupportedAlgorithm(oid, PATH, outcomeDepended)` once per OID in `Walk.unsupportedOids`,
 * `outcomeDepended` true exactly when the path is `NO_ISSUER(UNSUPPORTED_ALGORITHM)`. Nothing here throws except a
 * fatal error, an empty [chain], and a throw reading the leaf.
 */
internal fun decide(
    chain: PresentedCertificates,
    index: CandidateIndex,
    snapshot: AnchorSnapshot,
    context: DecideContext,
): PathDecision = Decider(chain, index, snapshot, context).run(presentedCut = true)

/** [decide] over a chain already in bytes. */
internal fun decide(
    chain: List<ByteArray>,
    index: CandidateIndex,
    snapshot: AnchorSnapshot,
    context: DecideContext,
): PathDecision = decide(ByteChain(chain), index, snapshot, context)

/**
 * [decide] for the walker-only harness (spec §9): step 3's leaf checks without its `MAX_PRESENTED` and
 * `MAX_PRESENTED_BYTES` cut, so fixtures (i), (s2), (t) and (y), which present more than `MAX_PRESENTED`
 * certificates, reach the walk. Test-visible only: no trust-manager path and no `Evaluator.evaluate` calls it, since on
 * every one of them those rows are cut at step 3. `@RevoktTestingApi`, so skipping the cut is an explicit opt-in.
 */
@RevoktTestingApi
internal fun decideWalkerHarness(
    chain: List<ByteArray>,
    index: CandidateIndex,
    snapshot: AnchorSnapshot,
    context: DecideContext,
): PathDecision = Decider(ByteChain(chain), index, snapshot, context).run(presentedCut = false)

/** One decision step 4 call's outcome. */
internal sealed interface PlatformCall {
    /** A usable path, leaf first: its first certificate is the presented leaf's bytes. */
    class Verified(
        val ders: List<ByteArray>,
    ) : PlatformCall

    /** The platform has no verified chain for this delegate. */
    object Unavailable : PlatformCall

    /** The call threw, or returned a path step 4 cannot use. */
    object Failed : PlatformCall
}

/**
 * One step-4 call: its path when usable, `Unavailable` for a null, `Failed` for a throw (anything but a fatal error,
 * an interrupt kept) or a path that is empty, holds a null, or does not start with [leaf], the presented leaf's bytes.
 */
@Suppress("TooGenericExceptionCaught") // §5.5's rule: every throwable but a fatal error is caught
internal inline fun platformCall(
    leaf: ByteArray,
    call: () -> List<ByteArray?>?,
): PlatformCall {
    val result =
        try {
            call()
        } catch (t: Throwable) {
            absorb(t)
            return PlatformCall.Failed
        } ?: return PlatformCall.Unavailable
    val ders = result.filterNotNull()
    return when {
        ders.isEmpty() || ders.size != result.size -> PlatformCall.Failed
        !ders[0].contentEquals(leaf) -> PlatformCall.Failed
        else -> PlatformCall.Verified(ders)
    }
}

/** Step 6's PKIX fallback, as decide uses it. */
private sealed interface Fallback {
    /** A validated fallback path: its certificates' match keys, leaf → anchor; their DER hashes; its leaf-issuer key. */
    class Path(
        val certs: List<MatchKeys>,
        val ders: List<ByteArray>,
    ) : Fallback {
        // Single source: the reported hashes are the held certificates' own DER hashes, in path order.
        val hashes: List<ByteString> get() = certs.map { it.bytesHash }
        val key: ByteString get() = certs[1].spkiHash
    }

    /** No fallback path was evaluated, for [reason]. */
    class NotUsed(
        val reason: FallbackReason,
    ) : Fallback
}

/**
 * Step 6 after no strict-DER path: whether a second walk over [candidates] (leaf first) that does not skip certificates
 * that are not strict DER finds a path, and if so the first failing clause on it; null when it finds none, or when no
 * candidate is not strict DER (the second walk would repeat the first). A second walk that spends its budget is
 * [NotStrict.Budget]: whether only such a path exists is unknown, so the decision fails closed, as on the first walk's
 * budget. Its findings and counters are not reported. With [anchorOnly] (after a `PRELOAD`-only walk, whose strict
 * `PRELOAD` path a `PRELOAD` path through such a certificate does not beat) only an `ANCHOR` path counts.
 */
private fun notStrictWalk(
    candidates: List<Cert>,
    index: CandidateIndex,
    context: DecideContext,
    anchorOnly: Boolean = false,
): NotStrict? {
    if (candidates.all { it.strictDer } && !index.hasNotStrictDer) return null
    val walk =
        reconstruct(
            candidates,
            index,
            context.verifier,
            context.probe,
            context.crossCallMemo,
            context.requiredEku,
            strictDer = false,
        )
    return when (walk) {
        // A path with no certificate that is not strict DER is one the first walk would have found; a verifier that
        // changes its answer between the walks can still produce one, and then nothing is NOT_DER.
        is Walk.Found -> {
            walk.path.certs
                .takeIf { !anchorOnly || walk.path.terminal == TerminalKind.ANCHOR }
                ?.firstNotNullOfOrNull { it.derClause }
                ?.let { NotStrict.Path(it) }
        }

        is Walk.Budget -> {
            NotStrict.Budget
        }

        is Walk.NotFound -> {
            null
        }
    }
}

/**
 * Step 3 on a leaf the parser rejects ([failed], its [bytes]): `NOT_DER` when its TLVs fail an encoding clause, else
 * `PARSE_FAILED` with the parser's reason.
 */
private fun unparsedDraft(
    failed: CertificateParse.Failed,
    bytes: ByteArray,
): Draft = unparsedClause(failed, bytes)?.let(::notDerDraft) ?: parseFailedDraft(failed.reason)

/** Step 3's `NOT_DER` exit, with [clause]. */
private fun notDerDraft(clause: DerClause): Draft = Draft(PathStatus.NOT_DER).apply { derClause = clause }

/** Step 3's `PARSE_FAILED` exit for a leaf the parser rejects, with [reason]: `STRUCTURE` or `OVERSIZE`. */
private fun parseFailedDraft(reason: ParseReason): Draft =
    Draft(PathStatus.PARSE_FAILED).apply {
        this.reason =
            parseReason(reason)
    }

/** The statuses `DEFAULT` allows with no path, on which L1 and L2 test what was presented (onecrl.md §4). */
private val ALLOWED_WITHOUT_PATH = setOf(PathStatus.NO_ISSUER, PathStatus.PARSE_FAILED)

/** Step 3's presented cut, with no walk. */
private fun budgetDraft(): Draft =
    Draft(PathStatus.PATH_BUDGET_EXCEEDED).apply { reason = PathReason.EXPLORATION_BUDGET }

/** What step 6 found beyond the strict-DER walk and fallback: a path only through a certificate that is not, or a spent budget. */
private sealed interface NotStrict {
    class Path(
        val clause: DerClause,
    ) : NotStrict

    data object Budget : NotStrict
}

/** One decision's state: the findings so far, the dropped count and whether `build` threw. */
@OptIn(RevoktInternalApi::class)
private class Decider(
    private val chain: PresentedCertificates,
    private val index: CandidateIndex,
    private val snapshot: AnchorSnapshot,
    private val context: DecideContext,
) {
    private val findings = ArrayList<Finding>()
    private var dropped = 0
    private val parses = arrayOfNulls<ParsedCertificate>(chain.size)

    /** The walk's candidates, leaf first, once step 5 or a `PLATFORM` chain's re-walk has read them; else empty. */
    private var candidates: List<Cert> = emptyList()

    /** A failing clause on a step-4 or step-6 path that was not used because it is not strict DER (the later one's). */
    private var notDerPath: DerClause? = null

    /** The step-4 path of [notDerPath], when that is the one. */
    private var setAside: SetAside? = null

    /** The leaf's failing keyability clause, once step 3 found it outside the profile (B139): it is walked, never queried. */
    private var unkeyable: KeyabilityClause? = null

    /** The indices of the chain beside a leaf the parser rejects, once step 3 stopped at one that is not `NOT_DER`. */
    private var besideLeaf: List<Int>? = null

    /** The first walk's verification memo, which the re-walk shares (onecrl.md §4). */
    private val memo: VerificationMemo = HashMap()

    fun run(presentedCut: Boolean): PathDecision {
        require(chain.size > 0) { "decide needs the leaf: the presented chain is empty" }
        // Step 3's leaf parse runs first because step 2 compares the parsed leaf. A leaf the parser rejects is never
        // an anchor by bytes, since the index holds parsed anchors only, so step 2 still decides before step 3. The
        // parser checks MAX_CERT_BYTES before it parses.
        val leaf =
            when (val r = chain.parse(0)) {
                is CertificateParse.Failed -> {
                    return unparsedLeaf(r, presentedCut)
                }

                is CertificateParse.Parsed -> {
                    index.cert(r.certificate).also { parses[0] = r.certificate }
                }
            }
        mismatch(leaf, 0)
        leaf.derClause?.let { return stopped(notDerDraft(it)) }
        if (index.isAnchorBytes(leaf)) return anchorLeaf(leaf)
        // From M2 a leaf outside the keyability profile is walked (B139); result() gates its status and its keys.
        unkeyable = leaf.keyabilityClause
        if (presentedCut && overPresented()) return presentedCut(leaf)
        context.stepFour?.let { step -> step.host?.let { host -> platform(step.paths, host, leaf) } }?.let { return it }
        presented(leaf)
        val walk =
            reconstruct(
                candidates,
                index,
                context.verifier,
                context.probe,
                context.crossCallMemo,
                context.requiredEku,
                memo = memo,
            )
        findings += walk.findings
        return when (walk) {
            is Walk.Found -> found(walk, leaf)
            is Walk.NotFound -> notFound(walk, leaf)
            is Walk.Budget -> budget(walk, leaf)
        }
    }

    /**
     * Step 3's exit for a leaf the parser rejects: `NOT_DER` when its TLVs fail a strict-DER encoding clause; else
     * `PARSE_FAILED`, or the budget status when a certificate is past the presented limits and so would go untested.
     */
    private fun unparsedLeaf(
        failed: CertificateParse.Failed,
        presentedCut: Boolean,
    ): PathDecision {
        val draft = unparsedDraft(failed, chain.bytes(0))
        if (draft.status == PathStatus.NOT_DER) return stopped(draft)
        val beside = besideUnparsedLeaf(chain, presentedCut).also { besideLeaf = it }
        return stopped(if (beside.size < chain.size - 1) budgetDraft() else draft)
    }

    /**
     * Step 4: the platform's verified path at host', else, after a failed call, at no host; null when neither gives a
     * usable path, or the platform has none for this delegate (no retry then: nothing failed).
     */
    private fun platform(
        paths: PlatformPaths,
        host: String,
        leaf: Cert,
    ): PathDecision? {
        val path =
            when (val first = platformCall(chain.bytes(0)) { paths.verified(host, null) }) {
                is PlatformCall.Verified -> {
                    first
                }

                PlatformCall.Unavailable -> {
                    question = null
                    return null
                }

                PlatformCall.Failed -> {
                    platformCall(chain.bytes(0)) { paths.verified(null, null) } as? PlatformCall.Verified
                        ?: return null
                }
            }
        val ders = path.ders
        var last = parses[0]
        val certs =
            ders.mapIndexed { i, der ->
                // The step-4 call checked the leaf's exact bytes, which step 3 parsed and checked.
                if (i == 0) return@mapIndexed leaf
                val parsed = CertificateParser.parse(der)
                derViolation(parsed, der)?.let {
                    notDerPath = it
                    val root = { (CertificateParser.parse(ders.last()) as? CertificateParse.Parsed)?.certificate }
                    setAside = SetAside(it, leaf, root) { last -> placedAsRoot(last, index, context.verifier) }
                    return null
                }
                last = (parsed as? CertificateParse.Parsed)?.certificate
                last?.let(MatchKeys::of)
            }
        val placed =
            lazy(LazyThreadSafetyMode.NONE) {
                placedAsRoot(last, index, context.verifier)
            }
        val key = if (ders.size == 1) leaf.spkiHash else certs[1]?.spkiHash
        return result(
            Draft(PathStatus.FOUND).apply {
                source = ChainSource.PLATFORM
                pathsFound = 1
                reportedPath = certs
                mtc = mtcPath(certs)
                this.placed = { placed.value }
                // On a PLATFORM chain the re-walk is step 5's walk, over the presented certificates read only then.
                rewalk = Rewalk({ presented(leaf) }, reads, index, context, memo, question, afterPreload = false)
            },
            keys = listOfNotNull(key),
            // Single source: each reported hash is the held certificate's own DER hash, parsed from ders[i].
            reported = ders.mapIndexed { i, der -> certs[i]?.bytesHash ?: der.toByteString().sha256() },
            leaf = leaf,
        )
    }

    /** What the re-walk asks the platform about the paths it finds; null where the platform names no path. */
    private var question: PlatformQuestion? = context.stepFour?.let { PlatformQuestion(it, index.canonicaliser) }

    /** What this decision has read of the presented chain so far, for the re-walk. */
    private val reads: () -> PresentedReads = { PresentedReads(dropped, parses.toList(), findings.toList()) }

    /**
     * Step 3's cut, over the encodings as presented, before any issuer is parsed or dropped (`MAX_PRESENTED` bounds
     * parsing). An issuer whose size cannot be read counts as no bytes; it is dropped when the walk reads it.
     */
    private fun overPresented(): Boolean {
        if (chain.size > RevoktLimits.MAX_PRESENTED) return true
        var bytes = chain.encodedSize(0)
        for (i in 1 until chain.size) bytes += issuer { chain.encodedSize(i) } ?: 0
        return bytes > RevoktLimits.MAX_PRESENTED_BYTES
    }

    /** [read] once: a re-walk that runs again, as the shadow's own does, drops and reports no certificate twice. */
    private fun presented(leaf: Cert): List<Cert> = candidates.ifEmpty { read(leaf).also { candidates = it } }

    /**
     * [leaf], then every other presented certificate the parser reads, in order; the rest are dropped, one whose read
     * throws included.
     */
    private fun read(leaf: Cert): List<Cert> {
        val certs = ArrayList<Cert>(chain.size)
        certs += leaf
        for (i in 1 until chain.size) {
            when (val r = issuer { chain.parse(i) }) {
                null, is CertificateParse.Failed -> {
                    dropped++
                }

                is CertificateParse.Parsed -> {
                    parses[i] = r.certificate
                    certs += index.cert(r.certificate).also { mismatch(it, i) }
                }
            }
        }
        return certs
    }

    private fun mismatch(
        c: Cert,
        certIndex: Int,
    ) {
        if (c.algorithmIdMismatch) {
            findings +=
                Finding.AlgorithmIdMismatch
                    .Builder()
                    .certIndex(certIndex)
                    .build()
        }
    }

    /** Step 3's exits before step 2 ([notDerDraft], [parseFailedDraft]): no key, no walk, nothing queried. */
    private fun stopped(draft: Draft): PathDecision =
        result(draft, keys = emptyList(), reported = emptyList(), leaf = null)

    /** Step 2: `Found([WalkPath([leaf], terminal = ANCHOR)])`; no walk ran. */
    private fun anchorLeaf(leaf: Cert): PathDecision =
        result(
            Draft(PathStatus.FOUND).apply {
                pathsFound = 1
                reportedPath = listOf(leaf)
                ders = listOf(leaf.der)
            },
            keys = listOf(leaf.spkiHash),
            reported = listOf(leaf.bytesHash),
            leaf = leaf,
        )

    /** Step 3's `Budget(EXPLORATION_BUDGET)` without a walk: no CRLite query and no `FallbackNotUsed`. */
    private fun presentedCut(leaf: Cert): PathDecision =
        result(
            budgetDraft(),
            keys = emptyList(),
            reported = emptyList(),
            leaf = leaf,
        )

    /**
     * Step 5's `Found`, final when its path ends at an anchor. A walk whose only path is `PRELOAD` runs step 6 first
     * (§5.1 step 5 [M2], §7.4 "The walk"): a usable fallback path is `FOUND([fallback], usedFallback = true)`; failing
     * that, an `ANCHOR` path through a certificate that is not strict DER (step 4's or the fallback's, each set aside for
     * one, or the second walk's that does not skip them) makes it `NOT_DER`, and a second walk that spends its budget
     * `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`, as on a walk `NotFound`; a `PRELOAD` path through such a certificate
     * does not beat the strict one, so an unsigned copy presented beside the chain cannot turn it into a reject; otherwise the
     * `PRELOAD` path is `FOUND`, keyed by its leaf issuer, with terminal `PRELOAD` and no anchor. Each exit carries the
     * one `FallbackNotUsed` of step 6's reason. A `PRELOAD` path is a found path for L3, so no `NO_ISSUER` or
     * `FALLBACK_LIMIT` exit applies. Without the strict-DER rule, re-encoding a presented certificate's unsigned envelope
     * would hide the `ANCHOR` path through it behind a shorter `PRELOAD` one, and with it any L1/L2 hit on it.
     */
    private fun found(
        walk: Walk.Found,
        leaf: Cert,
    ): PathDecision {
        val preload = walk.path.terminal == TerminalKind.PRELOAD
        val fallback = if (preload) fallback() else null
        if (fallback is Fallback.Path) {
            return walked(
                walk,
                Draft(PathStatus.FOUND).apply {
                    usedFallback = true
                    pathsFound = 1
                    reportedPath = fallback.certs
                    ders = fallback.ders
                },
                keys = listOf(fallback.key),
                reported = fallback.hashes,
                leaf = leaf,
                notUsed = null,
            )
        }
        val notUsed = (fallback as? Fallback.NotUsed)?.reason
        // Step 6's strict-DER rule after a PRELOAD-only walk (B171): only an ANCHOR path through a certificate that is
        // not strict DER counts, step 4's or the fallback's or the second walk's; a spent second walk fails closed, as in
        // notFound.
        val second =
            if (preload) {
                notDerPath?.let { NotStrict.Path(it) }
                    ?: notStrictWalk(candidates, index, context, anchorOnly = true)
            } else {
                null
            }
        val exit =
            when (second) {
                is NotStrict.Path -> {
                    Draft(PathStatus.NOT_DER).apply { derClause = second.clause }
                }

                NotStrict.Budget -> {
                    Draft(
                        PathStatus.PATH_BUDGET_EXCEEDED,
                    ).apply { reason = PathReason.EXPLORATION_BUDGET }
                }

                null -> {
                    null
                }
            }
        if (exit != null) return walked(walk, exit, emptyList(), emptyList(), leaf, notUsed)
        return walked(
            walk,
            Draft(PathStatus.FOUND).apply {
                pathsFound = 1
                terminal = walk.path.terminal
                reportedPath = walk.path.certs
                ders = walk.path.certs.map { it.der }
                inDate = walk.path.inDate(context.nowMillis)
                rewalk = Rewalk({ candidates }, reads, index, context, memo, question, afterPreload = preload)
            },
            keys = listOf(walk.leafKey),
            reported = walk.path.hashes(),
            leaf = leaf,
            notUsed = notUsed,
        )
    }

    /**
     * Step 6 on a walk `NotFound`: a fallback path is `FOUND`; otherwise a chain over `FALLBACK_MAX_PRESENTED` is
     * `PATH_BUDGET_EXCEEDED(FALLBACK_LIMIT)` (the fallback skipped or disabled, whether or not step 1 ran). Under
     * [DecideContext.platformOnly] any other is `NO_ISSUER(PLATFORM_ONLY)`: the platform accepted the chain whatever
     * the walk recorded, so a server's unsupported certificate cannot change what `platformOnly()` matches;
     * `walkerReason` and the `UnsupportedAlgorithm` findings keep the detail. Without it, any other is
     * `NO_ISSUER(UNSUPPORTED_ALGORITHM)` when the walk recorded an unsupported own signature OID ([reconstruct]),
     * else `NO_ISSUER` with the walker's reason. Either way it is the one rule `NO_ISSUER`, so the label a server can
     * steer changes only the diagnostic.
     */
    private fun notFound(
        walk: Walk.NotFound,
        leaf: Cert,
    ): PathDecision {
        val draft = Draft(PathStatus.FOUND).apply { walkerReason = walk.reason }
        val fallback = fallback()
        if (fallback is Fallback.Path) {
            return walked(
                walk,
                draft.apply {
                    usedFallback = true
                    pathsFound = 1
                    reportedPath = fallback.certs
                    ders = fallback.ders
                },
                keys = listOf(fallback.key),
                reported = fallback.hashes,
                leaf = leaf,
                notUsed = null,
            )
        }
        val second = notDerPath?.let { NotStrict.Path(it) } ?: notStrictWalk(candidates, index, context)
        if (second is NotStrict.Path) {
            draft.status = PathStatus.NOT_DER
            draft.derClause = second.clause
        } else if (second == NotStrict.Budget) {
            draft.status = PathStatus.PATH_BUDGET_EXCEEDED
            draft.reason = PathReason.EXPLORATION_BUDGET
        } else if (chain.size > RevoktLimits.FALLBACK_MAX_PRESENTED) {
            draft.status = PathStatus.PATH_BUDGET_EXCEEDED
            draft.reason = PathReason.FALLBACK_LIMIT
        } else {
            draft.status = PathStatus.NO_ISSUER
            draft.reason =
                when {
                    context.platformOnly -> PathReason.PLATFORM_ONLY
                    walk.unsupportedOids.isNotEmpty() -> PathReason.UNSUPPORTED_ALGORITHM
                    else -> noIssuerReason(walk.reason)
                }
        }
        return walked(walk, draft, emptyList(), emptyList(), leaf, (fallback as Fallback.NotUsed).reason)
    }

    /**
     * Step 6 on a walk `Budget`, which carries no path: `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)` whatever the
     * fallback does. A fallback path's key is the one key, evaluated only so that step 7 reports `REVOKED` when it is
     * reachable, and the fallback path is the reported one.
     */
    private fun budget(
        walk: Walk.Budget,
        leaf: Cert,
    ): PathDecision {
        val fallback = fallback()
        val path = fallback as? Fallback.Path
        return walked(
            walk,
            Draft(PathStatus.PATH_BUDGET_EXCEEDED).apply {
                reason = PathReason.EXPLORATION_BUDGET
                usedFallback = path != null
                reportedPath = path?.certs.orEmpty()
                ders = path?.ders.orEmpty()
            },
            keys = listOfNotNull(path?.key),
            reported = path?.hashes.orEmpty(),
            leaf = leaf,
            notUsed = (fallback as? Fallback.NotUsed)?.reason,
        )
    }

    /**
     * Step 6's PKIX fallback: `DISABLED` with none configured, `SKIPPED` over `FALLBACK_MAX_PRESENTED`, else one
     * `build` over the raw presented chain (copies, so the builder cannot change the caller's arrays). `FAILED` is a
     * null, a throw, or a path decide cannot use: shorter than the leaf and its issuer, holding a null element (a Java
     * builder), not starting with the presented leaf's bytes (a consumer builder's path could otherwise be keyed by an
     * unrelated issuer), not ending at an anchor by bytes, holding a certificate that does not parse, or failing the
     * walker's issuer rules ([issuersMayIssue], #225 and #237). Reading the result runs inside the catch, so nothing it
     * does escapes as an engine error.
     */
    @Suppress("TooGenericExceptionCaught") // §5.5's rule: every throwable but a fatal error is caught
    private fun fallback(): Fallback {
        val builder = context.fallback ?: return Fallback.NotUsed(FallbackReason.DISABLED)
        if (chain.size > RevoktLimits.FALLBACK_MAX_PRESENTED) return Fallback.NotUsed(FallbackReason.SKIPPED)
        return try {
            val presented =
                (0 until chain.size).mapNotNull {
                    if (it ==
                        0
                    ) {
                        chain.bytes(0)
                    } else {
                        issuer { chain.bytes(it) }
                    }
                }
            builder.build(presented.map { it.copyOf() }, snapshot, context.nowMillis)?.let { path(it) }
        } catch (t: Throwable) {
            absorb(t)
            null
        } ?: Fallback.NotUsed(FallbackReason.FAILED)
    }

    /**
     * A usable fallback [result], or null; [result] is typed as a Java builder may fill it. The path holds the leaf and
     * at least its issuer, every certificate parses and the walker's own issuer rules hold ([issuersMayIssue]), so a
     * consumer builder that skips them cannot key the decision by a key an end entity or a constrained CA certified
     * (#225, #237). The leaf-issuer key is the second certificate's SPKI hash.
     */
    private fun path(result: List<ByteArray?>): Fallback.Path? {
        val ders = result.map { it ?: return null }
        if (ders.size < 2 || !ders[0].contentEquals(chain.bytes(0))) return null
        val parsed = issuersMayIssue(ders) ?: return null
        val notStrict = parsed.firstNotNullOfOrNull { StrictDer.firstViolation(it) }
        if (notStrict != null) {
            notDerPath = notStrict
            return null
        }
        return Fallback.Path(parsed.map(MatchKeys::of), ders)
    }

    /**
     * The walker's issuer rules over a fallback path [ders], leaf → anchor: each certificate between them may issue
     * with the CAs under it ([IssuerProfile.mayIssue]: `cA`, `pathLenConstraint`, `keyCertSign`, and
     * [DecideContext.requiredEku] in extKeyUsage), and the nameConstraints of each certificate above the leaf, the
     * anchor's included, admit every certificate below it, the leaf's CN-ID included in a serverAuth request. The last
     * certificate is exempt from the issuer rules only because it is an anchor of the index by exact bytes: a path that
     * ends elsewhere (a builder returning `CertPath.getCertificates()`, which leaves the anchor out) fails. Null when
     * any of this does not hold, a certificate does not parse, or the name-constraint comparisons pass
     * [NameConstraints.MAX_COMPARISONS], which fails closed here as a failed build; else the parsed path.
     */
    private fun issuersMayIssue(ders: List<ByteArray>): List<ParsedCertificate>? {
        val parsed = ders.map { (CertificateParser.parse(it) as? CertificateParse.Parsed)?.certificate ?: return null }
        if (!index.isAnchorBytes(index.cert(parsed.last()))) return null
        for (i in 1 until parsed.size - 1) {
            if (!IssuerProfile.of(parsed[i]).mayIssue(i - 1, context.requiredEku)) return null
        }
        var comparisons = 0
        val budget =
            ComparisonBudget {
                if (comparisons >=
                    NameConstraints.MAX_COMPARISONS
                ) {
                    false
                } else {
                    true.also { comparisons++ }
                }
            }
        val names =
            parsed.mapIndexed { j, p ->
                PresentedName.of(p, commonName = j == 0 && context.requiredEku == RequiredEku.SERVER_AUTH)
            }
        for (i in 1 until parsed.size) {
            val nc = NameConstraints.of(parsed[i]) ?: continue
            for (j in 0 until i) {
                if (nc.check(names[j], budget) != NameConstraints.Result.CONFORMS) return null
            }
        }
        return parsed
    }

    /** An exit after the walk: the walk's stats and `UnsupportedAlgorithm` findings, then any `FallbackNotUsed`. */
    private fun walked(
        walk: Walk,
        draft: Draft,
        keys: List<ByteString>,
        reported: List<ByteString>,
        leaf: Cert,
        notUsed: FallbackReason?,
    ): PathDecision {
        draft.walkStats = walk.stats
        // An unkeyable leaf's NO_ISSUER is PARSE_FAILED (result()), so no outcome depended on an unsupported algorithm.
        val depended = draft.reason == PathReason.UNSUPPORTED_ALGORITHM && unkeyable == null
        for (oid in walk.unsupportedOids) {
            findings +=
                Finding.UnsupportedAlgorithm
                    .Builder()
                    .oid(oid)
                    .where(Layer.PATH)
                    .outcomeDepended(depended)
                    .build()
        }
        notUsed?.let {
            findings +=
                Finding.FallbackNotUsed
                    .Builder()
                    .reason(it)
                    .build()
        }
        return result(draft, keys, reported, leaf)
    }

    /**
     * The decision: [reported] is the reported path's DER hashes, leaf → terminal, empty when there is none; its last is
     * the anchor unless the terminal is `PRELOAD`, whose path has no anchor (§5.1 invariant). For a leaf outside the
     * keyability profile (step 3, B139) a `FOUND` or `NO_ISSUER` status is `PARSE_FAILED(PRODUCER_UNKEYABLE)`, every
     * exit carries its clause, and no key, serial or SCT is handed on, so step 7 queries nothing for it. On step
     * 4's [mtcPath] the profile does not apply: the clause is a detail only.
     */
    private fun result(
        draft: Draft,
        keys: List<ByteString>,
        reported: List<ByteString>,
        leaf: Cert?,
    ): PathDecision {
        val gated = unkeyable != null && !draft.mtc
        draft.keyabilityClause = unkeyable
        if (gated && (draft.status == PathStatus.FOUND || draft.status == PathStatus.NO_ISSUER)) {
            draft.status = PathStatus.PARSE_FAILED
            draft.reason = PathReason.PRODUCER_UNKEYABLE
        }
        val queried = leaf.takeIf { !gated }
        val path =
            Finding.Path
                .Builder()
                .status(draft.status)
                .source(draft.source)
                .reason(draft.reason)
                .issuerSpkiSha256s(if (queried == null) emptyList() else keys.map { it.toByteArray() })
                .anchorSha256(reported.lastOrNull()?.takeIf { draft.terminal == TerminalKind.ANCHOR }?.toByteArray())
                .build()
        val detail =
            PathDetail(
                walkerReason = draft.walkerReason,
                keyabilityClause = draft.keyabilityClause,
                derClause = draft.derClause,
                anchorSnapshotId = snapshot.id,
                usedFallback = draft.usedFallback,
                pathsFound = draft.pathsFound,
                reportedPathSha256s = reported,
                candidatesDropped = dropped,
                walkStats = draft.walkStats,
                terminal = draft.terminal,
            )
        val withoutPath = reported.isEmpty() && (draft.status in ALLOWED_WITHOUT_PATH || besideLeaf != null)
        return PathDecision(
            path,
            detail,
            if (queried == null) emptyList() else keys,
            queried?.serial,
            queried?.scts.orEmpty(),
            findings.toList(),
            parses.toList(),
            draft.reportedPath,
            draft.rewalk,
            // The status as it leaves here, so no exit without a path can forget it.
            if (!draft.inDate || withoutPath) {
                val issued = besideLeaf ?: (1 until chain.size)
                val read = candidates.takeIf { besideLeaf == null }
                PresentedUnpathed(chain, issued, index, context.verifier, read)
            } else {
                null
            },
            inDate = draft.inDate,
            mtc = draft.mtc,
            confirms = question?.takeIf { draft.ders.isNotEmpty() }?.let { { it.accepts(draft.ders) } },
            placed = draft.placed,
            setAside = setAside,
        )
    }

    private fun WalkPath.hashes(): List<ByteString> = certs.map { it.bytesHash }
}

/**
 * [read] of an issuer, or null when it throws anything but a fatal error (§5.5): that candidate is dropped, as
 * webpki skips a candidate whose parse fails and NSS ignores an unusable intermediate, so one bad issuer never
 * costs the leaf its verdict. An interrupt is kept ([absorb]).
 */
@Suppress("TooGenericExceptionCaught") // §5.5's rule: every throwable but a fatal error is caught
internal inline fun <T> issuer(read: () -> T): T? =
    try {
        read()
    } catch (t: Throwable) {
        absorb(t)
        null
    }

/**
 * The indices of [chain] after a leaf the parser rejects that step 3's limits leave (onecrl.md §4 "With no path"): those
 * within `MAX_PRESENTED`, in order while they fit `MAX_PRESENTED_BYTES`; all of them without the [cut]. The leaf is read
 * already and one over `MAX_CERT_BYTES` is never parsed, so neither spends the bytes: a server cannot push the rest past
 * the limit with one large certificate.
 */
private fun besideUnparsedLeaf(
    chain: PresentedCertificates,
    cut: Boolean,
): List<Int> {
    val all = 1 until chain.size
    if (!cut) return all.toList()
    var bytes = 0L
    return all.takeWhile { i ->
        val size = issuer { chain.encodedSize(i) } ?: 0
        if (size <= RevoktLimits.MAX_CERT_BYTES) bytes += size
        i < RevoktLimits.MAX_PRESENTED && bytes <= RevoktLimits.MAX_PRESENTED_BYTES
    }
}

/** A decision's path as [Decider] builds it: the public finding's [status] and [reason], and the detail beside it. */
private class Draft(
    var status: PathStatus,
) {
    var source: ChainSource = ChainSource.RECONSTRUCTED
    var reason: PathReason? = null
    var walkerReason: NoIssuerReason? = null
    var keyabilityClause: KeyabilityClause? = null
    var derClause: DerClause? = null
    var usedFallback = false
    var pathsFound = 0
    var walkStats = WalkStats(0, 0)
    var terminal = TerminalKind.ANCHOR
    var reportedPath: List<PathMatchCertificate?> = emptyList()

    /** The certificates of a [reportedPath] the platform did not name, to ask it about; empty for its own. */
    var ders: List<ByteArray> = emptyList()
    var rewalk: Rewalk? = null
    var inDate = true

    /** Set by step 4 alone: the platform verified [reportedPath], and it is an [mtcPath]. */
    var mtc = false

    /** Set by step 4 alone, whose path may not hold the root it ends at ([PathDecision.placed]). */
    var placed: () -> Boolean = { true }
}

/**
 * The first failing strict-DER clause of [der] (§9.2): of its parse, or of its TLVs when the parser rejects it as
 * `STRUCTURE`; null when it is strict DER, or the parser rejects it otherwise (`OVERSIZE`).
 */
internal fun derViolation(der: ByteArray): DerClause? = derViolation(CertificateParser.parse(der), der)

/** The first failing strict-DER clause of [der], whose parse is [parse], as [derViolation] reads it. */
internal fun derViolation(
    parse: CertificateParse,
    der: ByteArray,
): DerClause? =
    when (parse) {
        is CertificateParse.Parsed -> StrictDer.firstViolation(parse.certificate)
        is CertificateParse.Failed -> unparsedClause(parse, der)
    }

/** The strict-DER clause [der] fails where the parser rejects it as `STRUCTURE` ([failed]); else null. */
internal fun unparsedClause(
    failed: CertificateParse.Failed,
    der: ByteArray,
): DerClause? = if (failed.reason == ParseReason.STRUCTURE) StrictDer.encodingViolation(der) else null

/** The [PathReason] of a `PARSE_FAILED` leaf's [reason]. */
internal fun parseReason(reason: ParseReason): PathReason =
    when (reason) {
        ParseReason.STRUCTURE -> PathReason.STRUCTURE
        ParseReason.OVERSIZE -> PathReason.OVERSIZE
        ParseReason.PRODUCER_UNKEYABLE -> PathReason.PRODUCER_UNKEYABLE
    }

/** The [PathReason] of the walker's `NO_ISSUER` [reason]. */
internal fun noIssuerReason(reason: NoIssuerReason): PathReason =
    when (reason) {
        NoIssuerReason.NO_CANDIDATE -> PathReason.NO_CANDIDATE
        NoIssuerReason.ALL_CANDIDATES_INVALID -> PathReason.ALL_CANDIDATES_INVALID
        NoIssuerReason.UNANCHORED -> PathReason.UNANCHORED
        NoIssuerReason.UNSUPPORTED_ALGORITHM -> PathReason.UNSUPPORTED_ALGORITHM
        NoIssuerReason.PLATFORM_ONLY -> PathReason.PLATFORM_ONLY
    }
