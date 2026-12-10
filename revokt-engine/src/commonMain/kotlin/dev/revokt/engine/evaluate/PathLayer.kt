// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.absorb
import okio.ByteString

/**
 * One path found for the chain (onecrl.md §4 "Where it runs"): its [certs] from the leaf to the terminal, with the bytes
 * the path holds as match keys (null if unavailable), and what its last certificate is ([terminal]).
 */
internal class FoundPath(
    val certs: List<PathMatchCertificate?>,
    val terminal: TerminalKind,
)

/**
 * The L1/L2 layer's outcome (onecrl.md §4 "Hits", "Aggregation"): every [hits] finding, ordered by path in the order
 * found, then leaf to terminal, then by rule precedence; [reported], the index of the path that is `Verdict.path`; and
 * [rules], the path-level evidence rules that fire, those with a hit on that path once no aggregated path is clean.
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
 * dataset).
 *
 * - **Hits.** Every certificate of every path, the terminal included, is tested by each dataset in `Rule.PRECEDENCE`
 *   order of its rule. Each (rule, certificate, record) that hits is one `Finding.PathHit`, at its first occurrence, so
 *   a certificate on several paths gives one finding; `onReportedPath` says whether the certificate lies on the
 *   reported path.
 * - **Aggregation.** The paths aggregated are the `ANCHOR`-terminal ones, or every path when none ends at an anchor (the
 *   `PRELOAD`-terminal ones). A path is clean when it carries no hit. When one aggregated path is clean nothing fires
 *   and the first clean one is reported; when none is, the first aggregated path is reported (each carries a hit) and
 *   each rule with a hit on it fires, so a hit elsewhere fires nothing by itself. Nothing here reads the policy: an
 *   `ALLOW` outcome or an exemption applies afterwards, to the rules fired on the reported path.
 *
 * An unavailable certificate or a nonfatal matcher failure leaves that path unevaluable, not clean. The first
 * such failure goes to the catch boundary (§5.5) without dropping hits on the readable certificates.
 */
internal fun pathLayer(
    paths: List<FoundPath>,
    evidence: Map<Dataset, PathEvidence>,
): PathLayerResult {
    if (paths.isEmpty() || evidence.isEmpty()) return PathLayerResult.NONE
    val tested = PATH_LAYER_RULES.mapNotNull { (dataset, rule) -> evidence[dataset]?.let { Triple(dataset, rule, it) } }
    val found = LinkedHashMap<Triple<Rule, ByteString, String?>, Dataset>()
    val incomplete = BooleanArray(paths.size)
    var failure: Throwable? = null
    val rulesOnPath =
        paths.mapIndexed { i, path ->
            testPath(path, tested, found) { problem ->
                incomplete[i] = true
                if (failure == null) failure = problem
            }
        }
    val anchored = paths.indices.filter { paths[it].terminal == TerminalKind.ANCHOR }
    val aggregated = anchored.ifEmpty { paths.indices.toList() }
    val clean = aggregated.firstOrNull { !incomplete[it] && rulesOnPath[it].isEmpty() }
    val reported = clean ?: aggregated.firstOrNull { rulesOnPath[it].isNotEmpty() } ?: aggregated.first()
    val onReported = paths[reported].certs.mapNotNullTo(HashSet()) { it?.bytesHash }
    val hits =
        found.map { (key, dataset) ->
            Finding.PathHit
                .Builder()
                .rule(key.first)
                .dataset(dataset)
                .certSha256(key.second.toByteArray())
                .onReportedPath(key.second in onReported)
                .recordId(key.third)
                .build()
        }
    return PathLayerResult(hits, reported, if (clean == null) rulesOnPath[reported] else emptySet(), failure)
}

private fun testPath(
    path: FoundPath,
    tested: List<Triple<Dataset, Rule, PathEvidence>>,
    found: MutableMap<Triple<Rule, ByteString, String?>, Dataset>,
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
 * The paths [decision] found, for [pathLayer]: today at most one, its reported path (the walk's, a `PLATFORM` chain,
 * step 2's anchor leaf, a verified path or a fallback path; onecrl.md §4 "Where it runs"), with the certificates this
 * evaluation holds for it ([PathDecision.reportedPath]). A position decide could not parse, or whose certificate is not
 * the one the reported path's DER hash names, is null: the layer reports it unevaluable, never clean, and never
 * bridges it to infer a CRLSet serial's parent. A `FOUND` decision with no reported path is inconsistent and throws to
 * the catch boundary (§5.5); any other decision without one has no path to test.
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
    return listOf(FoundPath(certs, terminal))
}
