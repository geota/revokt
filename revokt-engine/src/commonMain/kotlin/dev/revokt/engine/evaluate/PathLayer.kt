// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.Dataset
import dev.revokt.DerClause
import dev.revokt.Finding
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.PresentedReads
import dev.revokt.engine.walker.RewalkEnd
import dev.revokt.engine.walker.Unpathed
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.mtcPath
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * One path found for the chain (onecrl.md §4 "Where it runs"): its [certs] from the leaf to the terminal, with the bytes
 * the path holds as match keys (null if unavailable), what its last certificate is ([terminal]), and whether it is in
 * date ([inDate]; a path the platform, the fallback or the caller validated is).
 */
internal class FoundPath(
    val certs: List<PathMatchCertificate?>,
    val terminal: TerminalKind,
    val inDate: Boolean = true,
)

/**
 * The L1/L2 layer's outcome (onecrl.md §4 "Hits", "Aggregation"): every [hits] finding, ordered by path in the order
 * found, then leaf to terminal, then by rule precedence; [reported], the index of the path that is `Verdict.path`; and
 * [rules], the path-level evidence rules that fire, those with a hit on that path once no aggregated path is clean.
 * [besideNotStrict]'s exit reports no path: it keeps the rules fired before it, and `PARSE_FAILED` where its status
 * replaces that one's.
 */
internal class PathLayerResult(
    val hits: List<Finding.PathHit>,
    val reported: Int,
    val rules: Set<Rule>,
    val failure: Throwable? = null,
) {
    companion object {
        /** No path, or no L1/L2 dataset with a generation: nothing tested, nothing fires. */
        val NONE: PathLayerResult = PathLayerResult(emptyList(), 0, emptySet())
    }
}

/**
 * Decision step 8's L1/L2 layer (spec §5.1, §4 "Path aggregation"; onecrl.md §4) over [paths], in the order found,
 * with [evidence], each L1/L2 dataset with a generation (a dataset without one tests nothing, and a hit needs no other
 * dataset); [PathTester] has the rules.
 */
internal fun pathLayer(
    paths: List<FoundPath>,
    evidence: Map<Dataset, PathEvidence>,
): PathLayerResult {
    if (paths.isEmpty() || evidence.isEmpty()) return PathLayerResult.NONE
    val tester = PathTester(evidence)
    paths.forEach(tester::add)
    return tester.result()
}

/**
 * The L1/L2 layer over paths added in the order found, each tested as it is added ([add]), so the re-walk can stop at
 * a clean one (onecrl.md §4).
 *
 * - **Hits.** Every certificate of every path, the terminal included, is tested by each dataset in `Rule.PRECEDENCE`
 *   order of its rule. Each (rule, certificate, record) that hits is one `Finding.PathHit`, at its first occurrence, so
 *   a certificate on several paths gives one finding; `onReportedPath` says whether the certificate lies on the
 *   reported path.
 * - **Aggregation** ([result]). The paths aggregated are the `ANCHOR`-terminal ones, or every path when none ends at an
 *   anchor (the `PRELOAD`-terminal ones). A path is clean when it is in date and carries no hit. When one aggregated
 *   path is clean nothing fires and the first clean one is reported; when none is, the first aggregated path with a hit
 *   is reported, one in date before any other, and each rule with a hit on it fires, so a hit elsewhere fires nothing
 *   by itself. When no aggregated path is in date ([anyInDate]), none can be the platform's: each rule with a hit on any
 *   path fires, and the first path with one is reported, an aggregated one before any other. Nothing here reads the
 *   policy: an `ALLOW` outcome or an exemption applies afterwards, to the rules fired.
 *
 * An unavailable certificate or a nonfatal matcher failure leaves that path unevaluable, not clean. The first such
 * failure goes to the catch boundary (§5.5) without dropping hits on the readable certificates.
 */
internal class PathTester(
    evidence: Map<Dataset, PathEvidence>,
) {
    private val tested = tested(evidence)
    private val found = LinkedHashMap<Triple<Rule, ByteString, String?>, Dataset>()
    private val paths = ArrayList<FoundPath>()
    private val incomplete = ArrayList<Boolean>()
    private val rulesOnPath = ArrayList<Set<Rule>>()
    private var failure: Throwable? = null

    private val leafRules = HashSet<Rule>()
    private var kept: Set<Rule> = emptySet()

    /** Whether a hit lies on a path's first certificate, the leaf, which is on every path. */
    val leafHit: Boolean get() = leafRules.isNotEmpty()

    /** The paths added so far, in the order found. */
    val size: Int get() = paths.size

    /** Tests [path] and adds it; true when it is clean: in date, no hit, and every certificate tested. */
    fun add(path: FoundPath): Boolean {
        var failed = false
        val rules =
            testPath(path, tested, found, leafRules::add) { problem ->
                failed = true
                if (failure == null) failure = problem
            }
        paths += path
        incomplete += failed
        rulesOnPath += rules + kept
        return path.inDate && !failed && rulesOnPath.last().isEmpty()
    }

    /**
     * Counts the leaf's hits so far on every path added from here on, since the leaf is on it: a CRLSet serial hit also
     * depends on the parent's key, and a path with another encoding of that key must not lose it.
     */
    fun keepLeafHits() {
        kept = leafRules.toSet()
    }

    /** The aggregated paths' indices: the `ANCHOR`-terminal ones, or every path when none ends at an anchor. */
    private fun aggregated(): List<Int> =
        paths.indices.filter { paths[it].terminal == TerminalKind.ANCHOR }.ifEmpty { paths.indices.toList() }

    /** Whether an aggregated path is in date. */
    fun anyInDate(): Boolean = aggregated().any { paths[it].inDate }

    /** Whether the last path added is in date, was tested throughout and carries no hit of a rule outside [rules]. */
    fun lastWithin(rules: Set<Rule>): Boolean =
        paths.last().inDate && !incomplete.last() && rules.containsAll(rulesOnPath.last())

    /** Whether any path carries a hit of a rule outside [rules]. */
    fun anyBeyond(rules: Set<Rule>): Boolean = rulesOnPath.any { !rules.containsAll(it) }

    /** Whether any path carries a hit. */
    fun anyHit(): Boolean = rulesOnPath.any { it.isNotEmpty() }

    /** The paths added, in the order found. */
    fun paths(): List<FoundPath> = paths.toList()

    /** The aggregation over the paths added so far; [PathLayerResult.NONE] when none was. */
    fun result(): PathLayerResult {
        if (paths.isEmpty()) return PathLayerResult.NONE
        val aggregated = aggregated()
        val inDate = aggregated.filter { paths[it].inDate }
        val clean = inDate.firstOrNull { !incomplete[it] && rulesOnPath[it].isEmpty() }
        // Every path is looked at last: it adds a PRELOAD path's hit, and only when no aggregated path is in date.
        val byHit = inDate + aggregated + if (inDate.isEmpty()) paths.indices.toList() else emptyList()
        val reported = clean ?: byHit.firstOrNull { rulesOnPath[it].isNotEmpty() } ?: aggregated.first()
        val rules =
            when {
                clean != null -> emptySet()
                inDate.isEmpty() -> rulesOnPath.flatMapTo(HashSet()) { it }
                else -> rulesOnPath[reported]
            }
        val onReported = paths[reported].certs.mapNotNullTo(HashSet()) { it?.bytesHash }
        val hits = pathHits(found) { it in onReported }
        return PathLayerResult(hits, reported, rules, failure)
    }
}

/** Each L1/L2 dataset of [evidence] with its rule, in `Rule.PRECEDENCE` order. */
private fun tested(evidence: Map<Dataset, PathEvidence>): List<Triple<Dataset, Rule, PathEvidence>> =
    PATH_LAYER_RULES.mapNotNull { (dataset, rule) -> evidence[dataset]?.let { Triple(dataset, rule, it) } }

/** One `PathHit` for each (rule, certificate, record) [found], in order. */
private fun pathHits(
    found: Map<Triple<Rule, ByteString, String?>, Dataset>,
    onReportedPath: (ByteString) -> Boolean,
): List<Finding.PathHit> =
    found.map { (key, dataset) ->
        Finding.PathHit
            .Builder()
            .rule(key.first)
            .dataset(dataset)
            .certSha256(key.second.toByteArray())
            .onReportedPath(onReportedPath(key.second))
            .recordId(key.third)
            .build()
    }

/**
 * The L1/L2 layer over a decision with no path (onecrl.md §4 "With no path"): every presented certificate of [unpathed]
 * is tested by each dataset, whatever its names say, since the platform accepted the chain by rules that are not
 * revokt's; then every anchor that was not presented, whose hits count only when it issued a presented certificate. No
 * path exists that could be clean, so each rule with a hit fires. Hits run in presented order, then the anchors in
 * snapshot order, then by rule precedence, none on a reported path. A matcher that throws costs its own answer for that
 * certificate alone: the first such failure goes to the catch boundary (§5.5) beside the other hits.
 */
private fun <C : PathMatchCertificate> unpathedLayer(
    unpathed: Unpathed<C>,
    evidence: Map<Dataset, PathEvidence>,
): PathLayerResult {
    val presented = unpathed.presented
    val parents = presented + unpathed.anchors
    val found = LinkedHashMap<Triple<Rule, ByteString, String?>, Dataset>()
    var failure: Throwable? = null

    fun test(
        cert: C,
        counts: () -> Boolean,
        anyIssuer: ((PathMatchCertificate) -> Boolean) -> Boolean,
    ) {
        for ((dataset, rule, matcher) in tested(evidence)) {
            guardMatch({ if (failure == null) failure = it }) {
                val records = matcher.hitsWithoutPath(cert, anyIssuer)
                if (records.isNotEmpty() && counts()) {
                    for (record in records) found.getOrPut(Triple(rule, cert.bytesHash, record)) { dataset }
                }
            }
        }
    }
    for (cert in presented) {
        test(cert, { true }) { listed ->
            parents.any {
                it.bytesHash != cert.bytesHash && listed(it) && unpathed.mayHaveIssued(cert, it)
            }
        }
    }
    // An anchor ends the platform's path, so no serial clause applies to it, as to a found path's terminal.
    for (anchor in unpathed.anchors) {
        val issued by lazy { unpathed.issuedPresented(anchor) }
        test(anchor, { issued }) { false }
    }
    return PathLayerResult(pathHits(found) { false }, 0, found.keys.mapTo(HashSet()) { it.first }, failure)
}

private fun testPath(
    path: FoundPath,
    tested: List<Triple<Dataset, Rule, PathEvidence>>,
    found: MutableMap<Triple<Rule, ByteString, String?>, Dataset>,
    leafHit: (Rule) -> Unit,
    failed: (Throwable) -> Unit,
): Set<Rule> {
    val rules = HashSet<Rule>()
    for (index in path.certs.indices) {
        val cert = path.certs[index]
        if (cert == null) {
            failed(IllegalStateException("certificate at reported path position $index is unavailable"))
            continue
        }
        for ((dataset, rule, matcher) in tested) {
            guardMatch(failed) {
                for (record in matcher.hits(path.certs, index)) {
                    rules += rule
                    if (index == 0) leafHit(rule)
                    found.getOrPut(Triple(rule, cert.bytesHash, record)) { dataset }
                }
            }
        }
    }
    return rules
}

@Suppress("TooGenericExceptionCaught") // §5.5: catch every throwable but a fatal one, without dropping other hits.
private inline fun guardMatch(failed: (Throwable) -> Unit, match: () -> Unit) {
    try {
        match()
    } catch (t: Throwable) {
        absorb(t)
        failed(t)
    }
}

/**
 * The first path [decision] found, for the layer: its reported path (the walk's, a `PLATFORM` chain,
 * step 2's anchor leaf, a verified path or a fallback path; onecrl.md §4 "Where it runs"), with the certificates this
 * evaluation holds for it ([PathDecision.reportedPath]). A position decide could not parse, or whose certificate is not
 * the one the reported path's DER hash names, is null: the layer reports it unevaluable, never clean, and never
 * bridges it to infer a CRLSet serial's parent. A `FOUND` decision with no reported path is inconsistent and throws to
 * the catch boundary (§5.5); any other decision without one has no path to test ([PathDecision.unpathed] is what is
 * tested instead).
 */
internal fun foundPaths(decision: PathDecision): List<FoundPath> {
    val hashes = decision.detail.reportedPathSha256s
    val terminal = decision.detail.terminalKind
    if (terminal == null) {
        // A FOUND decision always reports its path: one without is inconsistent, never a clean answer (§5.5).
        check(decision.path.status != PathStatus.FOUND) { "a FOUND decision reports no path" }
        return emptyList()
    }
    val held = decision.reportedPath
    val certs = hashes.mapIndexed { i, hash -> held.getOrNull(i)?.takeIf { it.bytesHash == hash } }
    return listOf(FoundPath(certs, terminal, decision.inDate))
}

/** Step 8's L1/L2 layer as it leaves the decision: [decision], after any re-walk, and the layer's [result]. */
internal class Layered(
    val decision: PathDecision,
    val result: PathLayerResult,
)

/**
 * Decision step 8's L1/L2 layer for [decision] with [evidence] (onecrl.md §4), and the re-walk when the decision carries
 * one ([PathDecision.rewalk]: not for a fallback path, a verified path or step 2's anchor leaf, which are evaluated
 * alone) and the first path is not in date, or has a hit and none on the leaf, which is on every path.
 *
 * The re-walk's paths are tested as they complete; a path already found, compared by its certificates' DER leaf to
 * terminal, is tested and counted once, so the first walk's path, which the re-walk yields again, counts once in
 * `pathsFound`. The aggregation then runs over every path found so far, a spent budget included, so the re-walk
 * never demotes the first walk's `Found` while an aggregated path is in date. When none is, the presented certificates
 * are tested too, and a spent budget is `PATH_BUDGET_EXCEEDED` ([noneInDate]). A `PRELOAD` path is then held against the certificates that are
 * not strict DER ([besideNotStrict]). The decision then reports the aggregation's path, its terminal and anchor;
 * `issuerSpkiSha256s` holds the reported path's key first, then each other path's in the order found, each distinct key
 * once (none for a leaf outside the keyability profile, which is never queried); `rewalkEnd` says how the re-walk
 * ended; and a `PLATFORM` decision's source becomes `MIXED` once the re-walk found a path besides the platform's (spec
 * §4 `ChainSource`: paths from both).
 *
 * A decision with [PathDecision.unpathed] has no path: it keeps its status, and its presented certificates and the
 * anchors that issued one are tested instead ([unpathedLayer]).
 */
@Suppress("TooGenericExceptionCaught") // §5.5: a re-walk throw short of a fatal one keeps the evidence completed.
internal fun layerPaths(
    decision: PathDecision,
    evidence: Map<Dataset, PathEvidence>,
    publish: (Layered) -> Unit = {},
): Layered {
    val first = if (evidence.isEmpty()) emptyList() else foundPaths(decision)
    if (first.isEmpty()) {
        val unpathed = decision.unpathed?.takeIf { evidence.isNotEmpty() }
        return Layered(decision, unpathed?.let { unpathedLayer(it, evidence) } ?: PathLayerResult.NONE).also(publish)
    }
    val tester = PathTester(evidence)
    first.forEach(tester::add)
    val rewalk = decision.rewalk
    val settle = { layered: Layered -> besideNotStrict(layered, evidence).also(publish) }
    // The first path is the one path so far: a hit on it, or its dates, means no found path is clean. An incomplete
    // first path in date with no hit runs none: its ENGINE_ERROR stands (B170). A leaf hit ends the search only on a path
    // in date: its rule may be allowed or exempt, and past a path out of date the platform's may carry another.
    val settled = decision.inDate && (tester.leafHit || !tester.anyHit())
    if (rewalk == null || settled) {
        return settle(Layered(decision, tester.result()))
    }
    tester.keepLeafHits()
    // The first path's evidence is the evaluation's before the re-walk starts, whatever the re-walk then does.
    publish(Layered(decision, tester.result()))
    // DER hashes leaf → terminal of each path found → whether it is clean; the first path is not.
    val found = hashMapOf(decision.detail.reportedPathSha256s to false)
    var failure: Throwable? = null
    val end =
        try {
            rewalk
                .run { path ->
                    found.getOrPut(path.certs.map { it.bytesHash }) {
                        tester.add(FoundPath(path.certs, path.terminal, rewalk.inDate(path)))
                    }
                }.end
        } catch (t: Throwable) {
            // A fatal error propagates; any other ends the re-walk where it stood, an incomplete check (ENGINE_ERROR)
            // over the paths completed so far, none of them a clean stop, so the first path's hit still fires.
            absorb(t)
            failure = t
            null
        }
    val tested = tester.result()
    val result = PathLayerResult(tested.hits, tested.reported, tested.rules, tested.failure ?: failure)
    val layered = Layered(rewalked(decision, tester, result.reported, end, rewalk.reads()), result)
    return settle(if (tester.anyInDate()) layered else noneInDate(layered, evidence, end))
}

/**
 * [layered] when no path found is in date (onecrl.md §4 "In date", B181). The platform's path is then none of them, so
 * what was presented is tested as with no path ([unpathedLayer]), and each rule with a hit fires too. Without it
 * an expired certificate would still stand in for a listed one that revokt's own issuer rules refuse. When the re-walk
 * [end]ed on its budget, a path not reached may be the platform's, through a listed certificate only the preload holds,
 * so the status is `PATH_BUDGET_EXCEEDED`, as a first walk's that finds no path in its budget.
 */
private fun noneInDate(
    layered: Layered,
    evidence: Map<Dataset, PathEvidence>,
    end: RewalkEnd?,
): Layered {
    val before = layered.result
    val beside = layered.decision.unpathed?.let { unpathedLayer(it, evidence) } ?: return layered
    // A certificate of a found path is presented too: its hit is one finding, the path's.
    val hits = (before.hits + beside.hits).distinctBy { Triple(it.rule, it.certSha256.toByteString(), it.recordId) }
    val problem = before.failure ?: beside.failure
    val tested =
        Layered(layered.decision, PathLayerResult(hits, before.reported, before.rules + beside.rules, problem))
    return if (end == RewalkEnd.BUDGET) pathless(tested, PathStatus.PATH_BUDGET_EXCEEDED) else tested
}

/**
 * [layered], unless its path, a `PRELOAD` one or one not in date, stands only because the walker skips certificates
 * that are not strict DER (onecrl.md §4 "Certificates that are not strict DER", B177). Re-encoding a certificate's
 * unsigned envelope takes no key and cuts the path at a preload certificate below it, or leaves one out of date alone,
 * and with it a hit above. So the paths are found again with those certificates in
 * ([dev.revokt.engine.walker.Rewalk.anyDer]). When one in date of the kind the re-walk stops at was tested throughout
 * and carries no rule beyond those [layered] fires (none, on a clean path), as a copy presented beside the honest
 * certificate leaves one, [layered] stands. When none is and one carries such a rule, the status is `NOT_DER`, as step
 * 6 decides when such a path ends at an anchor (B171); a spent budget is `PATH_BUDGET_EXCEEDED`, as step 6's second
 * walk is. Either only adds to what [layered] decided: its keys, which step 7 queries, and its fired rules, an
 * unkeyable leaf's `PARSE_FAILED` among them, and its failure stay, so a policy that allows `NOT_DER` allows no more
 * than before. A throw is an incomplete check over the evidence so far.
 */
@Suppress("TooGenericExceptionCaught") // §5.5: a throw short of a fatal one keeps the evidence completed.
private fun besideNotStrict(
    layered: Layered,
    evidence: Map<Dataset, PathEvidence>,
): Layered {
    val rewalk = layered.decision.rewalk ?: return layered
    val before = layered.result
    val tester = PathTester(evidence)
    var stands = false
    var clause: DerClause? = null
    var failure: Throwable? = null
    val end =
        try {
            rewalk
                .anyDer(layered.decision.inDate) { path ->
                    if (clause == null) clause = path.certs.firstNotNullOfOrNull { it.derClause }
                    tester.add(FoundPath(path.certs, path.terminal, rewalk.inDate(path)))
                    (tester.lastWithin(before.rules) && path.terminal == rewalk.stopsAt).also { stands = stands || it }
                }?.end
        } catch (t: Throwable) {
            absorb(t)
            failure = t
            null
        }
    val tested = tester.result()
    val status =
        when {
            stands -> null
            end == RewalkEnd.BUDGET -> PathStatus.PATH_BUDGET_EXCEEDED
            tester.anyBeyond(before.rules) -> PathStatus.NOT_DER
            else -> null
        }
    // Null too when every candidate is strict DER: then nothing was tested and [layered] is returned as it is.
    val problem = before.failure ?: failure ?: tested.failure.takeIf { !stands }
    if (status == null) {
        return Layered(layered.decision, PathLayerResult(before.hits, before.reported, before.rules, problem))
    }
    return pathless(
        Layered(layered.decision, PathLayerResult(before.hits + tested.hits, 0, before.rules, problem)),
        status,
        clause,
    )
}

/** [layered] with [status] in place of its path: its hits and fired rules stay, and no path is reported. */
private fun pathless(
    layered: Layered,
    status: PathStatus,
    clause: DerClause? = null,
): Layered {
    val before = layered.result
    // No path is reported, so no hit is on it.
    val hits = before.hits.map { it.newBuilder().onReportedPath(false).build() }.distinct()
    // The new status fires its own rule only, so the one it replaces is kept beside it (step 3's unkeyable leaf).
    val replaced = setOfNotNull(Rule.PARSE_FAILED.takeIf { layered.decision.path.status == PathStatus.PARSE_FAILED })
    return Layered(
        pathless(layered.decision, status, clause),
        PathLayerResult(hits, 0, before.rules + replaced, before.failure),
    )
}

/** [decision] with [status] in place of its path: no reported path, as step 6's exits, its leaf-issuer keys kept. */
private fun pathless(
    decision: PathDecision,
    status: PathStatus,
    clause: DerClause?,
): PathDecision =
    PathDecision(
        decision.path
            .newBuilder()
            .status(status)
            .reason(PathReason.EXPLORATION_BUDGET.takeIf { status == PathStatus.PATH_BUDGET_EXCEEDED })
            .anchorSha256(null)
            .build(),
        decision.detail.notStrict(clause.takeIf { status == PathStatus.NOT_DER }),
        decision.issuerKeys,
        decision.serial,
        decision.scts,
        decision.findings,
        decision.parses,
    )

/**
 * [decision] after a re-walk that ended [end] (null when it threw), with [tester]'s paths found, [reported] the index of
 * the reported one, and the presented chain's [reads] as they stand after it. It is in date when an
 * aggregated path is: a `PRELOAD` path reported for its hit beside `ANCHOR` paths out of date is not the platform's. Whether
 * the reported path is an [mtcPath] is asked again, and with it whether the keyability profile applies (spec §5.1
 * step 3).
 */
private fun rewalked(
    decision: PathDecision,
    tester: PathTester,
    reported: Int,
    end: RewalkEnd?,
    reads: PresentedReads,
): PathDecision {
    val paths = tester.paths()

    // Every path past the first is the re-walk's, of the walker's own certificates, leaf and issuer at least.
    fun key(i: Int): ByteString? = if (i == 0) decision.issuerKeys.firstOrNull() else paths[i].certs[1]?.spkiHash
    val path = paths[reported]
    val mtc = mtcPath(path.certs, path.terminal)
    val gated = decision.detail.keyabilityClause != null && !mtc
    val keys =
        if (gated) {
            emptyList()
        } else {
            (listOf(key(reported)) + paths.indices.map(::key)).filterNotNull().distinct()
        }
    val hashes =
        if (reported == 0) decision.detail.reportedPathSha256s else path.certs.map { requireNotNull(it).bytesHash }
    val old = decision.path
    val finding =
        old
            .newBuilder()
            .status(if (gated) PathStatus.PARSE_FAILED else PathStatus.FOUND)
            .reason(PathReason.PRODUCER_UNKEYABLE.takeIf { gated })
            // MIXED only when the paths found come from both: a re-walk that found the platform's path alone leaves it.
            .source(if (old.source == ChainSource.PLATFORM && paths.size > 1) ChainSource.MIXED else old.source)
            .issuerSpkiSha256s(keys.map { it.toByteArray() })
            .anchorSha256(hashes.last().takeIf { path.terminal == TerminalKind.ANCHOR }?.toByteArray())
            .build()
    return PathDecision(
        finding,
        decision.detail.rewalked(end, paths.size, hashes, path.terminal, reads.dropped),
        keys,
        decision.serial,
        decision.scts,
        reads.findings,
        reads.parses,
        if (reported == 0) decision.reportedPath else path.certs,
        decision.rewalk,
        decision.unpathed,
        inDate = tester.anyInDate(),
        mtc = mtc,
    )
}
