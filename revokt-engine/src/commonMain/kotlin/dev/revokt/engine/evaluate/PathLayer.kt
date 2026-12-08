// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.RevoktInternalApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.Cert
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.absorb
import okio.ByteString
import okio.ByteString.Companion.toByteString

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
 * step 2's anchor leaf, a verified path or a fallback path; onecrl.md §4 "Where it runs"). Step 4 and fallback paths
 * have detached match keys from their actual bytes, which the path cache keeps without retaining DER or parses. Else the
 * decision keeps the path's DER hashes, and each certificate is read back from [index]'s anchors or the presented
 * [chain] (on a cache hit the call's live chain) or the index's preload; an issuer read that throws is skipped as decide skips it.
 *
 * Missing certificates retain their positions: a gap is never bridged to infer a CRLSet serial's parent.
 */
internal fun foundPaths(
    decision: PathDecision,
    chain: PresentedCertificates,
    index: CandidateIndex,
): List<FoundPath> {
    val hashes = decision.detail.reportedPathSha256s
    val terminal = decision.detail.terminalKind ?: return emptyList()
    decision.detachedMatchKeys?.let { return listOf(FoundPath(it, terminal)) }
    val presented = PresentedByHash(chain, index)
    val certs = hashes.map { hash -> index.anchor(hash) ?: presented[hash] ?: index.preload(hash) }
    return listOf(FoundPath(certs, terminal))
}

/** The presented certificates by DER hash, read lazily in presented order and kept, as [index]'s [Cert]s. */
private class PresentedByHash(
    private val chain: PresentedCertificates,
    private val index: CandidateIndex,
) {
    private val read = HashMap<ByteString, Int>()
    private var next = 0

    operator fun get(hash: ByteString): Cert? {
        val at = read[hash] ?: scanFor(hash) ?: return null
        return guarded { (chain.parse(at) as? CertificateParse.Parsed)?.let { index.cert(it.certificate) } }
    }

    private fun scanFor(hash: ByteString): Int? {
        while (next < chain.size) {
            val i = next++
            val bytes = guarded { chain.bytes(i) } ?: continue
            val h = bytes.toByteString().sha256()
            read.getOrPut(h) { i }
            if (h == hash) return i
        }
        return null
    }

    /** [block], or null when it throws anything but a fatal error (§5.5), an interrupt kept ([absorb]). */
    @Suppress("TooGenericExceptionCaught") // §5.5's rule: every throwable but a fatal error is caught
    private inline fun <T> guarded(block: () -> T): T? =
        try {
            block()
        } catch (t: Throwable) {
            absorb(t)
            null
        }
}
