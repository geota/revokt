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
import dev.revokt.engine.policy.firedRule
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.PlatformQuestion
import dev.revokt.engine.walker.PresentedReads
import dev.revokt.engine.walker.RewalkEnd
import dev.revokt.engine.walker.SetAside
import dev.revokt.engine.walker.Unpathed
import dev.revokt.engine.walker.WalkPath
import dev.revokt.engine.walker.absorb
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * One path found for the chain (onecrl.md §4 "Where it runs"): its [certs] from the leaf to the terminal, with the bytes
 * the path holds as match keys (null if unavailable), what its last certificate is ([terminal]), and whether it is in
 * date ([inDate]; a path the platform, the fallback or the caller validated is). [placed] says whether an `ANCHOR`
 * terminal is known to be the root ([PathDecision.placed]).
 */
internal class FoundPath(
    val certs: List<PathMatchCertificate?>,
    val terminal: TerminalKind,
    val inDate: Boolean = true,
    val placed: () -> Boolean = { true },
)

/**
 * The L1/L2 layer's outcome (onecrl.md §4 "Hits", "Aggregation"): every [hits] finding, ordered by path in the order
 * found, then leaf to terminal, then by rule precedence; [reported], the index of the path that is `Verdict.path`; and
 * [rules], the path-level evidence rules that fire, those with a hit on that path once no aggregated path is clean.
 * [besideNotStrict]'s exit reports no path: it keeps the rules fired before it, and the rule of the
 * status that its own replaces.
 *
 * [distrusted] are the certificates the policy's condition distrusts, ordered as [hits], and [conditionTested] is
 * whether the path reported was tested in full with it (spec §4.1 "On a path"): false without a condition, and until
 * such a test is done. [distrustTested] is the same for the distrust dates (§4.2), whose hits are [hits] of `DISTRUST_AFTER`
 * after the others; where the test was not done [rules] has `DISTRUST_AFTER_UNCHECKED`. [distrustCleared] is whether a clean path
 * was confirmed and held against the dates in full, and [heldPastDate] whether the path reported was, and is past its date.
 * `DISTRUST_AFTER` in [rules] does not say that, since a path the platform refused fires it too. [rootKnown] is false when
 * the platform can be asked about the path reported and has not accepted it, or its root was not placed for the dates.
 */
internal data class PathLayerResult(
    val hits: List<Finding.PathHit>,
    val reported: Int,
    val rules: Set<Rule>,
    val failure: Throwable? = null,
    val distrusted: List<Finding.DistrustedCertificate> = emptyList(),
    val conditionTested: Boolean = false,
    val distrustTested: Boolean = false,
    val distrustCleared: Boolean = false,
    val heldPastDate: Boolean = false,
    val rootKnown: Boolean = true,
) {
    companion object {
        /** No path, or no path rule in force: nothing tested, nothing fires. */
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
    val tester = PathTester(PathRules(evidence))
    paths.forEach(tester::add)
    return tester.result()
}

/** The paths one policy may put to the platform (spec §4.1 "On Android", §4.2 "Which path counts"). */
private const val MAX_QUESTIONS = 2

/** What one `Finding.PathHit` is for: the rule, the certificate's DER hash and the record. */
private typealias HitKey = Triple<Rule, ByteString, String?>

/**
 * The path rules over paths added in the order found, each tested as it is added ([add]), so the re-walk can stop at
 * a clean one (onecrl.md §4).
 *
 * - **Hits.** Every certificate of every path, the terminal included, is tested by each dataset in `Rule.PRECEDENCE`
 *   order of its rule. Each (rule, certificate, record) that hits is one `Finding.PathHit`, at its first occurrence, so
 *   a certificate on several paths gives one finding; `onReportedPath` says whether this hit was made on the reported
 *   path, since a CRLSet serial hit also depends on the path's parent key.
 * - **The condition** (spec §4.1 "On a path") is asked about every path too: a certificate it distrusts is a hit of
 *   `DISTRUST_CONDITION` on that path, and a path it could not be asked about in full is not clean.
 * - **The distrust dates** (§4.2) are asked about the root of every path: a root past its date is a hit of `DISTRUST_AFTER` on
 *   that path. They add a hit or an open question to a path and are otherwise treated as the condition is.
 * - **Aggregation** ([result]). The paths aggregated are the `ANCHOR`-terminal ones, or every path when none ends at an
 *   anchor (the `PRELOAD`-terminal ones). A path is clean when it is in date and carries no hit. When one aggregated
 *   path is clean nothing fires and the first clean one is reported, one the condition and the dates could be asked about
 *   before any other; when none is, the first aggregated path with a hit is reported, one in date before any other, and each
 *   rule with a hit on it fires, so a hit elsewhere fires nothing by itself. When no aggregated path is in date
 *   ([anyInDate]), none can be the platform's: each rule with a hit on any path fires, and the first path with one is
 *   reported, an aggregated one before any other. One that is not aggregated never answers the condition: a
 *   certificate it distrusts there still fires `DISTRUST_CONDITION`, but the test is not complete. Nothing here reads the policy: an `ALLOW` outcome or an exemption
 *   applies afterwards, to the rules fired.
 *
 * An unavailable certificate or a nonfatal matcher failure leaves that path unevaluable, not clean. The first such
 * failure goes to the catch boundary (§5.5) without dropping hits on the readable certificates.
 */
internal class PathTester(
    private val rules: PathRules,
) {
    private val tested = tested(rules.evidence)
    private val found = LinkedHashMap<HitKey, Dataset>()
    private val paths = ArrayList<TestedPath>()
    private var failure: Throwable? = null

    private val leafHits = HashSet<HitKey>()
    private var kept: Set<HitKey> = emptySet()

    /**
     * Whether another path can do better than the first, which is in date: it has a hit, or a certificate that the
     * condition or the dates could not be asked about, and no hit that every path has, one on the leaf that holds whatever
     * the root is.
     */
    val worthSearching: Boolean
        get() =
            leafHits.isEmpty() && !paths.first().condition.leafAlways &&
                paths.first().let { it.hit || it.condition.unread || it.dates.unread }

    /** The paths added so far, in the order found. */
    val size: Int get() = paths.size

    /** Tests [path] and adds it; true when it is clean: in date, no hit, and every certificate tested. */
    fun add(path: FoundPath): Boolean {
        var failed = false
        val hits =
            testPath(path, tested, found, leafHits::add) { problem ->
                failed = true
                if (failure == null) failure = problem
            }
        return TestedPath(path, hits, hits + kept, failed, condition(path), dates(path)).also(paths::add).clean
    }

    private fun condition(path: FoundPath): ConditionAnswer {
        val condition = rules.condition ?: return ConditionAnswer.NO_CONDITION
        var answer = ConditionAnswer.FAILED
        guardMatch({ if (failure == null) failure = it }) { answer = ask(condition, rules.origins, path, rules.host) }
        return answer
    }

    private fun dates(path: FoundPath): DateAnswer {
        val dates = rules.dates ?: return DateAnswer.NO_DATES
        var answer = DateAnswer.FAILED
        guardMatch({ if (failure == null) failure = it }) { answer = ask(dates, path) }
        return answer
    }

    /**
     * Counts the leaf's hits so far on every path added from here on, since the leaf is on it: a CRLSet serial hit also
     * depends on the parent's key, and a path with another encoding of that key must not lose it.
     */
    fun keepLeafHits() {
        kept = leafHits.toSet()
    }

    /** The paths the platform named or accepted; null where there is nobody to ask, so that every path counts as one. */
    private var confirmed: MutableSet<Int>? = null

    /** From here on only the paths given to [confirm] are confirmed (spec §4.1 "On Android", §4.2 "Which path counts"). */
    fun confirmedOnly() {
        confirmed = HashSet()
    }

    /** The platform named or accepted [path]. */
    fun confirm(path: Int) {
        confirmed?.add(path)
    }

    fun isConfirmed(path: Int): Boolean = confirmed?.contains(path) != false

    /** Whether [path] is confirmed and was held against the dates in full, whatever they say of it. */
    private fun held(path: Int): Boolean = rules.dates != null && isConfirmed(path) && paths[path].dates.complete

    /** Whether the first path was held against the dates in full, so that only the platform's word on it is missing. */
    val firstHeldIfConfirmed: Boolean get() = rules.dates != null && paths.first().dates.complete

    /** Whether the dates need no other path: a confirmed one was held against them in full. */
    val anyHeld: Boolean get() = paths.indices.any(::held)

    /** Whether [path] ends at a root past its date and is one to ask about for that: in date, its root known. */
    fun datedInDate(path: Int): Boolean = paths[path].datedInDate

    /** Whether the condition or the dates, where in force, were asked about the first path in full. */
    val firstComplete: Boolean
        get() =
            (rules.condition != null && paths.first().condition.complete) || firstHeldIfConfirmed

    /**
     * The aggregated paths' indices: the `ANCHOR`-terminal ones, or every path when none ends at an anchor. Under a condition,
     * or once a path ends at a root past its date, only the first and the confirmed ones are among them (§4.2).
     */
    private fun aggregated(): List<Int> {
        val confirmedOnly = rules.condition != null || paths.any { it.dates.passed != null }
        val all = paths.indices.filter { !confirmedOnly || it == 0 || isConfirmed(it) }
        return all.filter { paths[it].path.terminal == TerminalKind.ANCHOR }.ifEmpty { all }
    }

    /** Whether an aggregated path is in date. */
    fun anyInDate(): Boolean = aggregated().any { paths[it].path.inDate }

    /** Whether the last path added is in date, was tested throughout and carries no hit of a rule outside [rules]. */
    fun lastWithin(rules: Set<Rule>): Boolean =
        paths.last().let { it.path.inDate && !it.incomplete && rules.containsAll(it.evidenceRules) }

    /** Whether any path carries a hit of a rule outside [rules], the dates' on a path in date alone (§4.2). */
    fun anyBeyond(rules: Set<Rule>): Boolean = paths.any { !rules.containsAll(it.evidenceRules) }

    /** The paths added, in the order found. */
    fun paths(): List<FoundPath> = paths.map { it.path }

    /** The aggregation over the paths added so far; [PathLayerResult.NONE] when none was. */
    fun result(): PathLayerResult {
        if (paths.isEmpty()) return PathLayerResult.NONE
        val aggregated = aggregated()
        val inDate = aggregated.filter { paths[it].path.inDate }
        val passing = inDate.filter { paths[it].passing }
        val clean = passing.firstOrNull { paths[it].condition.complete } ?: passing.firstOrNull()
        // A PRELOAD path's L1/L2 hit counts beside ANCHOR paths only when no aggregated path is in date.
        val chosen =
            clean
                ?: (inDate + aggregated).firstOrNull { paths[it].hit }
                ?: paths.indices.firstOrNull { inDate.isEmpty() && paths[it].hits.isNotEmpty() }
                ?: aggregated.first()
        // §4.2 "Which path counts", 3: the rules of the path it replaces stay, beside those of its own hits.
        val pastDate = pastDateInstead()
        val reported = pastDate ?: chosen
        val fired = if (clean != null) emptySet() else listRules(chosen, inDate.isEmpty())
        val shown = paths[reported]
        val cleared = inDate.any { paths[it].clean && held(it) }
        val distrustTested = cleared || (reported in aggregated && held(reported))
        return PathLayerResult(
            hits = pathHits(found) { it in shown.made } + pastDate(paths, shown.dates.passed),
            reported = reported,
            rules =
                fired + paths[chosen].ownRules + shown.rules + shown.ownRules +
                    dateRules(inDate.isEmpty(), distrustTested),
            failure = failure,
            distrusted = distrusted(paths, shown.condition),
            conditionTested = listOf(chosen, reported).all { it in aggregated && conditionTested(it) },
            distrustTested = distrustTested,
            distrustCleared = cleared,
            heldPastDate = pastDate != null,
            rootKnown = isConfirmed(reported) && !shown.dates.unread,
        )
    }

    /** The first confirmed path past its date, when no confirmed one was held against the dates and is not; else null. */
    private fun pastDateInstead(): Int? {
        val held = paths.indices.filter(::held)
        return held.firstOrNull().takeIf { held.all { paths[it].dates.passed != null } }
    }

    private fun conditionTested(path: Int): Boolean =
        rules.condition != null && paths[path].condition.complete && isConfirmed(path)

    /** The L1/L2 rules that fire where no path is clean: any path's when none is in date ([outOfDate]). */
    private fun listRules(
        reported: Int,
        outOfDate: Boolean,
    ): Set<Rule> = if (outOfDate) paths.flatMapTo(HashSet()) { it.rules } else paths[reported].rules

    /** What the dates say beside the reported path; with no aggregated path in date ([outOfDate]) any one in date counts. */
    private fun dateRules(
        outOfDate: Boolean,
        tested: Boolean,
    ): Set<Rule> =
        setOfNotNull(
            Rule.DISTRUST_AFTER.takeIf { outOfDate && paths.any { it.datedInDate } },
            Rule.DISTRUST_AFTER_UNCHECKED.takeIf { rules.dates != null && !tested },
        )
}

/**
 * One path as [PathTester] tested it: the L1/L2 hits [made] on it, and [hits], those that count on it, with the leaf's kept
 * ones; whether that test was [incomplete]; and the answers of the condition and of the distrust dates.
 */
private class TestedPath(
    val path: FoundPath,
    val made: Set<HitKey>,
    val hits: Set<HitKey>,
    val incomplete: Boolean,
    val condition: ConditionAnswer,
    val dates: DateAnswer,
) {
    /** The path carries a hit, the condition's and the dates' included. */
    val hit: Boolean = hits.isNotEmpty() || condition.hits.isNotEmpty() || dates.passed != null

    /** In date with no hit, and tested throughout by L1 and L2. */
    val passing: Boolean = path.inDate && !incomplete && !hit

    /**
     * [passing], and every rule in force was asked about it: the dates as far as a path of its kind allows, since one that
     * ends at a preload certificate never has a root to test.
     */
    val clean: Boolean = passing && condition.complete && !dates.unread

    /** It ends at a root past its date, is in date itself, and that root is known. */
    val datedInDate: Boolean = dates.passed != null && dates.complete

    /** The L1/L2 rules with a hit on it. */
    val rules: Set<Rule> get() = hits.mapTo(HashSet()) { it.first }

    /** [rules], and the dates' when it is one that counts where no path is in date. */
    val evidenceRules: Set<Rule> get() = if (datedInDate) rules + Rule.DISTRUST_AFTER else rules

    /** The rules of the condition and of the dates that hit it. */
    val ownRules: Set<Rule> get() =
        setOfNotNull(
            Rule.DISTRUST_CONDITION.takeIf { condition.hits.isNotEmpty() },
            Rule.DISTRUST_AFTER.takeIf { dates.passed != null },
        )
}

/** One finding for each root past its date that one of [paths] ends at, at its first occurrence. */
private fun pastDate(
    paths: List<TestedPath>,
    reported: ByteString?,
): List<Finding.PathHit> =
    paths.mapNotNull { it.dates.passed }.distinct().map {
        Finding.PathHit
            .Builder()
            .rule(Rule.DISTRUST_AFTER)
            .dataset(Dataset.DISTRUST_AFTER)
            .certSha256(it.toByteArray())
            .onReportedPath(it == reported)
            .build()
    }

/** One finding for each certificate the condition distrusts on one of [paths], at its first occurrence. */
private fun distrusted(
    paths: List<TestedPath>,
    reported: ConditionAnswer,
): List<Finding.DistrustedCertificate> =
    // The reported path's answer first, so that one certificate has one value: under another root it can have another.
    paths.flatMap { it.condition.hits.keys }.distinct().map { hit ->
        val rested = reported.hits[hit] ?: paths.firstNotNullOf { it.condition.hits[hit] }
        Finding.DistrustedCertificate
            .Builder()
            .certSha256(hit.cert.toByteArray())
            .key(hit.key)
            .isIssuer(hit.isIssuer)
            .onReportedPath(hit in reported.hits)
            .restedOnUnknown(rested)
            .build()
    }

/** Each L1/L2 dataset of [evidence] with its rule, in `Rule.PRECEDENCE` order. */
private fun tested(evidence: Map<Dataset, PathEvidence>): List<Triple<Dataset, Rule, PathEvidence>> =
    PATH_LAYER_RULES.mapNotNull { (dataset, rule) -> evidence[dataset]?.let { Triple(dataset, rule, it) } }

/** One `PathHit` for each (rule, certificate, record) [found], in order. */
private fun pathHits(
    found: Map<HitKey, Dataset>,
    onReportedPath: (HitKey) -> Boolean,
): List<Finding.PathHit> =
    found.map { (key, dataset) ->
        Finding.PathHit
            .Builder()
            .rule(key.first)
            .dataset(dataset)
            .certSha256(key.second.toByteArray())
            .onReportedPath(onReportedPath(key))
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
    val found = LinkedHashMap<HitKey, Dataset>()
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
    found: MutableMap<HitKey, Dataset>,
    leafHit: (HitKey) -> Unit,
    failed: (Throwable) -> Unit,
): Set<HitKey> {
    val hits = HashSet<HitKey>()
    for (index in path.certs.indices) {
        val cert = path.certs[index]
        if (cert == null) {
            // Without L1/L2 evidence nothing was asked of it here; the condition has its own answer for it.
            if (tested.isNotEmpty()) {
                failed(IllegalStateException("certificate at reported path position $index is unavailable"))
            }
            continue
        }
        for ((dataset, rule, matcher) in tested) {
            guardMatch(failed) {
                for (record in matcher.hits(path.certs, index)) {
                    val hit = HitKey(rule, cert.bytesHash, record)
                    hits += hit
                    if (index == 0) leafHit(hit)
                    found.getOrPut(hit) { dataset }
                }
            }
        }
    }
    return hits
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
    return listOf(FoundPath(certs, terminal, decision.inDate, decision.placed))
}

/**
 * Step 8's path rules as they leave the decision: [decision], after any re-walk, and the layer's [result]. [judged] is the
 * decision whose path CT judges (spec §5.7 "The decision"): the one [besideSetAside] replaced, else [decision] itself.
 */
internal class Layered(
    val decision: PathDecision,
    val result: PathLayerResult,
    val judged: PathDecision = decision,
)

/**
 * Decision step 8's path rules for [decision] (onecrl.md §4, spec §4.1 "On a path"), those of [rules], and the re-walk
 * when the decision carries one ([PathDecision.rewalk]: not for a fallback path, a verified path or step 2's anchor
 * leaf, which are evaluated alone) and the first path is not in date, or another can do better
 * ([PathTester.worthSearching]).
 *
 * The re-walk's paths are tested as they complete; a path already found, compared by its certificates' DER leaf to
 * terminal, is tested and counted once, so the first walk's path, which the re-walk yields again, counts once in
 * `pathsFound`. The aggregation then runs over every path found so far, a spent budget included, so the re-walk never
 * demotes the first walk's `Found` while an aggregated path is in date. When none is, the presented certificates are
 * tested too, and a spent budget is `PATH_BUDGET_EXCEEDED` ([noneInDate]). A `PRELOAD` path is then held against the
 * certificates that are not strict DER ([besideNotStrict]). With a source of the CT log list and no path rule in force
 * the re-walk looks for a path in date alone, and one that finds none leaves the first path. The decision then reports the aggregation's path, its
 * terminal and anchor; `issuerSpkiSha256s` holds the reported path's key first, then each other path's in the order
 * found, each distinct key once (none for a leaf outside the keyability profile, which is never queried); `rewalkEnd`
 * says how the re-walk ended; and a `PLATFORM` decision's source becomes `MIXED` once the re-walk found a path besides
 * the platform's (spec §4 `ChainSource`: paths from both).
 *
 * On Android the platform is asked about paths it did not name ([Questions]): under a condition, or once a path ends at a
 * root past its date, another path than the first counts only when it accepts it, and any path answers the condition
 * and the dates only then (spec §4.2 "Which path counts").
 *
 * A decision with [PathDecision.unpathed] has no path: it keeps its status, and its presented certificates and the
 * anchors that issued one are tested instead ([unpathedLayer]).
 */
@Suppress("TooGenericExceptionCaught") // §5.5: a re-walk throw short of a fatal one keeps the evidence completed.
internal fun layerPaths(
    decision: PathDecision,
    rules: PathRules,
    publish: (Layered) -> Unit = {},
): Layered {
    val evidence = rules.evidence
    val first = if (rules.askNothing(decision.inDate)) emptyList() else foundPaths(decision)
    if (first.isEmpty()) return withoutPath(decision, evidence).also(publish)
    val tester = PathTester(rules)
    first.forEach(tester::add)
    val questions = Questions(decision, rules, tester)
    val rewalk = decision.rewalk
    val settle = { layered: Layered ->
        besideSetAside(besideNotStrict(layered, rules), decision.setAside, rules).also(publish)
    }
    // The first path is the one path so far: a hit on it, or its dates, means no found path is clean. A first path in
    // date that only L1/L2 could not be tested on runs none: its ENGINE_ERROR stands (B170). A leaf hit ends the search
    // only on a path in date: its rule may be allowed or exempt, and past a path out of date the platform's may carry
    // another. With the dates one more thing starts the search: the platform refuses that path.
    val settled = decision.inDate && !tester.worthSearching
    if (rewalk == null || settled) {
        publish(Layered(decision, tester.result()))
        val done = questions.first() || !tester.firstHeldIfConfirmed
        if (rewalk == null || done) return settle(Layered(decision, tester.result()))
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
                        val clean = tester.add(FoundPath(path.certs, path.terminal, rewalk.inDate(path)))
                        questions.ends(path, tester.size - 1, clean)
                    }
                }.end
        } catch (t: Throwable) {
            // A fatal error propagates; any other ends the re-walk where it stood, an incomplete check (ENGINE_ERROR)
            // over the paths completed so far, none of them a clean stop, so the first path's hit still fires.
            absorb(t)
            failure = t
            null
        }
    questions.last()
    val tested = tester.result()
    val result = tested.copy(failure = tested.failure ?: failure)
    val layered = Layered(rewalked(decision, tester, result.reported, end, rewalk.reads()), result)
    return settle(if (tester.anyInDate()) layered else noneInDate(layered, rules, end))
}

private fun withoutPath(
    decision: PathDecision,
    evidence: Map<Dataset, PathEvidence>,
): Layered {
    val unpathed = decision.unpathed?.takeIf { evidence.isNotEmpty() }
    return Layered(decision, unpathed?.let { unpathedLayer(it, evidence) } ?: PathLayerResult.NONE)
}

/**
 * The platform's say in one policy's path rules (spec §4.1 "On Android", §4.2 "Which path counts"): which paths are put to
 * it, two at most, and which it confirmed, for [tester]. A path it refuses does not end the re-walk, so the hits and
 * issuer keys of the paths after it still count. A throw leaves the path unconfirmed.
 */
private class Questions(
    decision: PathDecision,
    private val rules: PathRules,
    private val tester: PathTester,
) {
    /** Asks about the first path; null when the platform named it, or there is nobody to ask. */
    private val confirms = decision.confirms.takeIf { rules.asksPlatform }
    private val question = decision.rewalk?.question.takeIf { rules.asksPlatform }
    private val stopsAt = decision.rewalk?.stopsAt
    private var left = MAX_QUESTIONS
    private var firstAsked = false
    private var otherAsked = false
    private val others = HashMap<Int, WalkPath>()

    init {
        if (confirms != null || question != null) {
            tester.confirmedOnly()
            if (confirms == null) tester.confirm(0)
        }
    }

    /** Whether the first path is confirmed, asking about it when it was not named and can answer a rule. */
    fun first(): Boolean {
        if (confirms != null && !firstAsked && tester.firstComplete) {
            firstAsked = true
            put(0, confirms)
        }
        return tester.isConfirmed(0)
    }

    /** Whether [path], at [index] among the tester's, ends the re-walk: the first [clean] one is asked about. */
    fun ends(
        path: WalkPath,
        index: Int,
        clean: Boolean,
    ): Boolean {
        if (question == null) return clean
        others[index] = path
        if (clean && path.terminal == stopsAt && !otherAsked) {
            otherAsked = true
            ask(index, path)
        }
        return clean && tester.isConfirmed(index)
    }

    /** After the re-walk: the first path, if it is still reported, and then those past their root's date. */
    fun last() {
        if (question == null) return
        if (tester.result().reported == 0) first()
        if (rules.dates == null) return
        for ((index, path) in others.entries.sortedBy { it.key }) {
            if (left > 0 && !tester.anyHeld && tester.datedInDate(index)) ask(index, path)
        }
    }

    private fun ask(
        index: Int,
        path: WalkPath,
    ) {
        val accepts = question ?: return
        put(index) { accepts.accepts(path.certs.map { it.der }) }
    }

    private fun put(
        index: Int,
        accepted: () -> Boolean,
    ) {
        left--
        if (accepted()) tester.confirm(index)
    }
}

/**
 * [layered] when no path found is in date (onecrl.md §4 "In date", B181). The platform's path is then none of them, so
 * what was presented is tested as with no path ([unpathedLayer]), and each rule with a hit fires too. Without it
 * an expired certificate would still stand in for a listed one that revokt's own issuer rules refuse. When the re-walk
 * [end]ed on its budget, a path not reached may be the platform's, through a listed certificate only the preload holds,
 * so the status is `PATH_BUDGET_EXCEEDED`, as a first walk's that finds no path in its budget. With no path rule in force
 * no hit can be hidden, so [layered] stands (B247).
 */
private fun noneInDate(
    layered: Layered,
    rules: PathRules,
    end: RewalkEnd?,
): Layered {
    if (rules.none) return layered
    val before = layered.result
    val beside = layered.decision.unpathed?.let { unpathedLayer(it, rules.evidence) } ?: return layered
    // A certificate of a found path is presented too: its hit is one finding, the path's.
    val hits = together(before.hits, beside.hits)
    val problem = before.failure ?: beside.failure
    val tested =
        Layered(layered.decision, before.copy(hits = hits, rules = before.rules + beside.rules, failure = problem))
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
 * walk is. The policy's condition takes no part, and the distrust dates do when no path is in date: an expired copy
 * beside the certificate that is not strict DER would hide a dated root in the same way (spec §4.2). Either only adds to what [layered] decided: its keys, which step 7
 * queries, and its fired rules, an unkeyable leaf's `PARSE_FAILED` among them, and its failure stay, so a policy that
 * allows `NOT_DER` allows no more than before. A throw is an incomplete check over the evidence so far.
 */
@Suppress("TooGenericExceptionCaught") // §5.5: a throw short of a fatal one keeps the evidence completed.
private fun besideNotStrict(
    layered: Layered,
    rules: PathRules,
): Layered {
    val asked = PathRules(rules.evidence, dates = rules.dates.takeIf { !layered.decision.inDate })
    val rewalk = layered.decision.rewalk?.takeIf { !asked.none } ?: return layered
    val before = layered.result
    val tester = PathTester(asked)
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
        return Layered(layered.decision, before.copy(failure = problem))
    }
    return pathless(
        Layered(layered.decision, before.copy(hits = together(before.hits, tested.hits), failure = problem)),
        status,
        clause,
    )
}

/**
 * [layered] with the status `NOT_DER` when the platform's own path, which step 4 [setAside] as not strict DER, ends at a
 * root past its date and no confirmed path is clean or past its own (spec §4.2 "Certificates that are not strict DER"); [layered]
 * itself otherwise. Any other path is then the server's to add, one the platform refuses or a list holds included. It only
 * adds to what [layered] decided, [besideNotStrict]'s search included: the rule of the status it replaces stays, and CT
 * still judges the path it replaces.
 */
private fun besideSetAside(
    layered: Layered,
    setAside: SetAside?,
    rules: PathRules,
): Layered {
    val before = layered.result
    if (rules.dates == null || setAside == null) return layered
    if (before.distrustCleared || before.heldPastDate) return layered
    val tester = PathTester(PathRules(emptyMap(), dates = rules.dates))
    tester.add(FoundPath(setAside.certs, TerminalKind.ANCHOR, placed = setAside.placed))
    if (!tester.datedInDate(0)) return layered
    val hits = together(before.hits, tester.result().hits)
    val left = pathless(Layered(layered.decision, before.copy(hits = hits)), PathStatus.NOT_DER, setAside.clause)
    return Layered(left.decision, left.result, judged = layered.decision)
}

/** [hits] and [more], a finding both have once, those of a root past its date last (`Finding.PathHit`). */
private fun together(
    hits: List<Finding.PathHit>,
    more: List<Finding.PathHit>,
): List<Finding.PathHit> =
    (hits + more)
        .distinctBy { Triple(it.rule, it.certSha256.toByteString(), it.recordId) }
        .sortedBy { it.rule == Rule.DISTRUST_AFTER }

/**
 * [layered] with [status] in place of its path: its hits and fired rules stay, `DISTRUST_AFTER_UNCHECKED` among them (spec §4.2
 * "On a path"), and no path is reported.
 */
private fun pathless(
    layered: Layered,
    status: PathStatus,
    clause: DerClause? = null,
): Layered {
    val before = layered.result
    // No path is reported, so no hit is on it.
    val hits = before.hits.map { it.newBuilder().onReportedPath(false).build() }.distinct()
    val distrusted = before.distrusted.map { it.newBuilder().onReportedPath(false).build() }
    // The new status fires its own rule only, so the one it replaces is kept beside it: step 3's unkeyable leaf, a spent budget.
    val given = layered.decision.path.status
    val replaced = setOfNotNull(given.firedRule())
    return Layered(
        pathless(layered.decision, status, clause),
        PathLayerResult(hits, 0, before.rules + replaced, before.failure, distrusted),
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
            .anchorCertSha256(null)
            .build(),
        decision.detail.notStrict(clause.takeIf { status == PathStatus.NOT_DER }),
        decision.issuerKeys,
        decision.serial,
        decision.scts,
        decision.findings,
        decision.parses,
        rootError = decision.rootError,
    )

/**
 * [decision] after a re-walk that ended [end] (null when it threw), with [tester]'s paths found, [reported] the index of
 * the reported one, and the presented chain's [reads] as they stand after it. It is in date when the
 * reported path is and an aggregated one is: a path in date that could not be tested does not vouch for one out of date, and
 * a `PRELOAD` path reported for its hit beside `ANCHOR` paths out of date is not the platform's. An
 * MTC path stays one only while it is the reported path: one the re-walk found was not verified by the platform (spec
 * §5.1 step 3).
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
    val mtc = decision.mtc && reported == 0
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
            .anchorCertSha256(hashes.last().takeIf { path.terminal == TerminalKind.ANCHOR }?.toByteArray())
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
        inDate = path.inDate && tester.anyInDate(),
        mtc = mtc,
        // The first path stays the platform's or the caller's when it is reported, and may lack its root as before.
        placed = path.placed,
        rootError = decision.rootError,
    )
}
