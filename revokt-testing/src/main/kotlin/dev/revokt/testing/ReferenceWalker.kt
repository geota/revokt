// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.RevoktTestingApi
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal

/**
 * The §9.1 oracle: a relation-aware, uncapped reference walker. [walk] takes a presented chain (leaf first) and returns
 * the lowercase-hex SHA-256 of every leaf-issuer SPKI on a sound path, so the fuzzer's P2 compares by value;
 * [walkByName] the same over name-related links only. The walker stops at its first path, so P2 reads them as a
 * bracket: its one key is in [walk]'s set, and when [walkByName]'s is not empty it finds a path.
 *
 * - A **sound path** is leaf → … → terminal where every link is [VerifyResult.VERIFIED] by [verifier] under the next
 *   certificate's key and the terminal is in [anchors] by exact bytes; an anchor ends the path (its own signature is
 *   never verified). It holds at most `MAX_DEPTH + 1` certificates including the terminal; a longer one is a dead end
 *   (spec §5.1 Limits, "same convention in the reference walker"). There is no other limit.
 * - **Candidates** of a node are the anchors and presented certificates related to it, other than the node; a
 *   certificate that is not related is never a candidate (§5.1). **Related** is spec §5.1's test: subject equal to the
 *   node's issuer as raw bytes or under [canonicalSubject] (null, or a throw, is no canonical match), or SKI equal to
 *   the node's AKI keyIdentifier; [walkByName] drops the SKI clause. A presented certificate or anchor that is not
 *   strict DER ([CertSlice.strictDer], the generator's forms) is never a candidate, as the walker skips it (§9.2).
 * - **Loops:** a certificate with the leaf's raw subject and raw SPKI is never a candidate, as the walker skips a
 *   candidate repeating a certificate on its path and the leaf is on every path. A repeat higher up is not modelled:
 *   on name-related links it can always be cut out (the repeated certificate is related and verifies where its first
 *   copy did), so [walkByName] is exact for the walker; only a first copy related by SKI alone can make the walker
 *   miss a path [walk] counts, which neither reference builds (both chain by name).
 * - All keys with a path, so the result does not depend on the presented order. Below the leaf only whether a sound
 *   path exists matters; certificates already on the path are never candidates. A shortest path never repeats a
 *   certificate, so an exhaustive depth-first walk over paths without repeats finds one within the depth bound exactly
 *   when the shortest one is within it. The walker therefore computes each reachable certificate's distance to an
 *   anchor in the graph without the leaf instead of enumerating paths: the same answer, in polynomial time on stuffed
 *   chains.
 * - A candidate that is not an anchor must be a CA: the JDK reads its basicConstraints with `cA = TRUE`
 *   (`X509Certificate.getBasicConstraints() >= 0`; a certificate the JDK cannot parse is not one). The JDK, not
 *   revokt's extension reader, so the oracle checks the walker's CA test rather than sharing it. #237's other
 *   issuer rules (`pathLenConstraint`, keyUsage, extKeyUsage, nameConstraints) are not modelled: the generator writes
 *   none of those extensions, and `pathLenConstraint` and nameConstraints depend on the path below a certificate,
 *   which this distance computation does not track. Fixtures (ar) and (as) cover them.
 * - A link is verified only when [verifier] answers `VERIFIED`; a throw counts as not verified, as §5.1 treats a
 *   verifier throw as `INVALID` "for any verifier" (P7 runs a throwing verifier). It catches what the walker catches:
 *   every throwable but a fatal one (§5.5: a `VirtualMachineError` other than `StackOverflowError`), so an [Error]
 *   such as `AssertionError` or `StackOverflowError` is a failed link here too (#159).
 * - Exact-byte duplicates are one certificate. A certificate the kit's own DER reader rejects is no candidate (the
 *   kit is built from revokt's public API only, spec §3, so it does not share revokt's parser); an unparseable leaf
 *   has no keys. That reader matches revokt's candidacy on the generator's plain DER only ([CertSlice] lists where
 *   they differ), so the walk is an oracle for generated worlds, not for arbitrary malformed certificates. A leaf
 *   that is an anchor by bytes returns its own key (decision step 2).
 *
 * Key families (§5.1 `CandidateIndex.related()`) only order candidates, so they do not change the result and are not
 * modelled.
 *
 * [path] is one sound path the walk counts, for the fuzzer's fake `PathBuilderFallback` (§9.1: "a fake
 * `PathBuilderFallback` equal to the reference"): a shortest one, ties broken by the issuer's SPKI hash, then its bytes
 * hash, so it does not depend on the presented order either.
 *
 * [canonicalSubject] exists for relatedness tests only; the fuzzer runs both walkers with the platform canonicaliser
 * (§9.1).
 *
 * [preload] (from 0.4, B149) is the preload set: its certificates are candidates too, after the anchors and the
 * presented ones (an exact-byte duplicate of either is that one), held to the same rules. [walkPreload] gives
 * `refPreloadKeys`, the leaf-issuer keys of the sound paths that end at a preload certificate from which no anchor can be
 * reached within the depth bound (a terminal of last resort, spec §7.4 "The walk"), and [walkPreloadByName] the same
 * over name-related links only.
 *
 * The second constructor's `listed` (from 0.4, B149) is the fuzzer's L1/L2 stub: a certificate it lists, by DER, is a
 * hit. A sound path is **clean** when it holds no listed certificate; [walkClean] gives `refClean`, the leaf-issuer keys
 * of the clean paths of the kind onecrl.md §4 aggregates (to an anchor, or to a preload certificate when [walk] has no
 * key), and [walkCleanByName] `refCleanByName`, over name-related links only. A clean path to an anchor is a sound path
 * of the graph without the listed certificates, so the same distance computation answers it. A path to a preload
 * certificate counts only where it ends, judged on the whole graph, listed certificates included: no anchor and no
 * other preload certificate is reachable from its terminal within the depth bound, as the re-walk yields only the path
 * to the preload certificate nearest the root (B143, B170). So for leaf → I → P with I and P preloaded and P listed,
 * leaf → I is no clean path. A listed leaf has none.
 *
 * [walkAnyDer] and [walkAnyDerByName] are [walk] and [walkByName] with the presented certificates that are not strict
 * DER as candidates too: the keys of decision step 6's second walk to an anchor (B171), with no budget. The anchors stay
 * the strict ones, as every generated world's are; step 6 also ends at an anchor that is not strict DER.
 * [walkCleanAnyDer] and [walkCleanAnyDerByName] are [walkClean] and [walkCleanByName] likewise, for step 8's test of a
 * clean `PRELOAD` path beside such certificates (B177).
 */
@RevoktTestingApi
public class ReferenceWalker(
    anchors: List<ByteArray>,
    private val verifier: SignatureVerifier,
    private val canonicalSubject: (ByteArray) -> String? = ::platformCanonicalSubject,
    preload: List<ByteArray> = emptyList(),
) {
    private var listed: (ByteArray) -> Boolean = { false }

    /** A reference whose L1/L2 stub lists the certificates [listed] answers true for (B149). */
    public constructor(
        anchors: List<ByteArray>,
        verifier: SignatureVerifier,
        preload: List<ByteArray>,
        listed: (ByteArray) -> Boolean,
        canonicalSubject: (ByteArray) -> String? = ::platformCanonicalSubject,
    ) : this(anchors, verifier, canonicalSubject, preload) {
        this.listed = listed
    }

    private val anchors: Map<String, Node> =
        anchors.mapNotNull { node(it)?.takeIf { n -> n.strictDer } }.associateBy { it.bytesHash }

    private val preload: Map<String, Node> =
        preload
            .mapNotNull { node(it)?.takeIf { n -> n.strictDer && n.bytesHash !in this.anchors } }
            .associateBy { it.bytesHash }

    public fun walk(presented: List<ByteArray>): Set<String> = walk(presented, byName = false)

    public fun walkByName(presented: List<ByteArray>): Set<String> = walk(presented, byName = true)

    public fun walkAnyDer(presented: List<ByteArray>): Set<String> = walk(presented, byName = false, anyDer = true)

    public fun walkAnyDerByName(presented: List<ByteArray>): Set<String> = walk(presented, byName = true, anyDer = true)

    public fun walkPreload(presented: List<ByteArray>): Set<String> = walkPreload(presented, byName = false)

    public fun walkPreloadByName(presented: List<ByteArray>): Set<String> = walkPreload(presented, byName = true)

    public fun walkClean(presented: List<ByteArray>): Set<String> = walkClean(presented, byName = false)

    public fun walkCleanByName(presented: List<ByteArray>): Set<String> = walkClean(presented, byName = true)

    public fun walkCleanAnyDer(presented: List<ByteArray>): Set<String> =
        walkClean(presented, byName = false, anyDer = true)

    public fun walkCleanAnyDerByName(presented: List<ByteArray>): Set<String> =
        walkClean(presented, byName = true, anyDer = true)

    /** The clean keys of the aggregated kind: to an anchor when [walk] (by [byName]) has a key, else to a preload one. */
    private fun walkClean(
        presented: List<ByteArray>,
        byName: Boolean,
        anyDer: Boolean = false,
    ): Set<String> {
        if (presented.isEmpty()) return emptySet()
        val leaf = node(presented[0]) ?: return emptySet()
        if (leaf.listed) return emptySet()
        if (walk(presented, byName, anyDer).isEmpty()) return cleanPreload(presented, leaf, byName, anyDer)
        if (leaf.bytesHash in anchors) return setOf(leaf.spkiHash)
        return Search(presented, leaf, byName, clean = true, anyDer = anyDer).issuers.map { it.spkiHash }.toSet()
    }

    /**
     * The leaf issuers with a clean path to a preload certificate where a path ends ([ends], on the whole graph): the
     * clean graph gives the paths, the whole graph says which terminals the re-walk completes.
     */
    private fun cleanPreload(
        presented: List<ByteArray>,
        leaf: Node,
        byName: Boolean,
        anyDer: Boolean,
    ): Set<String> {
        if (preload.isEmpty()) return emptySet()
        val whole = Search(presented, leaf, byName, anyDer = anyDer)
        val clean = Search(presented, leaf, byName, clean = true, anyDer = anyDer)
        val maxDistance = MAX_DEPTH - 1
        val keys = LinkedHashSet<String>()
        for (issuer in clean.verified) {
            val hops = clean.graph.hops(issuer, maxDistance)
            if (hops.any { (hash, h) -> hash in preload && ends(whole, hash, h, maxDistance) }) keys += issuer.spkiHash
        }
        return keys
    }

    /**
     * Whether a path that reaches the preload certificate [hash] [h] links above the leaf's issuer ends there in
     * [whole]'s graph: no anchor and no other preload certificate is reachable from it within the [max] links left.
     */
    private fun ends(
        whole: Search,
        hash: String,
        h: Int,
        max: Int,
    ): Boolean {
        val toAnchor = whole.distances[hash]
        if (toAnchor != null && h + toAnchor <= max) return false
        return whole.graph
            .hops(preload.getValue(hash), max - h)
            .keys
            .none { it != hash && it in preload }
    }

    /**
     * The leaf issuers with a path to a preload certificate P, P itself included, within the depth bound, such that no
     * anchor is reachable from P on a path that fits in it: from P's shortest distance from the issuer, P's shortest
     * distance to an anchor would take the path past `MAX_DEPTH + 1` certificates, or there is none.
     */
    private fun walkPreload(
        presented: List<ByteArray>,
        byName: Boolean,
    ): Set<String> {
        if (presented.isEmpty() || preload.isEmpty()) return emptySet()
        val leaf = node(presented[0]) ?: return emptySet()
        if (leaf.bytesHash in anchors) return emptySet()
        val search = Search(presented, leaf, byName)
        val maxDistance = MAX_DEPTH - 1
        val keys = LinkedHashSet<String>()
        for (issuer in search.verified) {
            val hops = search.graph.hops(issuer, maxDistance)
            val terminal =
                hops.any { (hash, h) ->
                    hash in preload && search.distances[hash].let { d -> d == null || h + d > maxDistance }
                }
            if (terminal) keys += issuer.spkiHash
        }
        return keys
    }

    private fun walk(
        presented: List<ByteArray>,
        byName: Boolean,
        anyDer: Boolean = false,
    ): Set<String> {
        if (presented.isEmpty()) return emptySet()
        val leaf = node(presented[0]) ?: return emptySet()
        if (leaf.bytesHash in anchors) return setOf(leaf.spkiHash)
        return Search(presented, leaf, byName, anyDer = anyDer).issuers.map { it.spkiHash }.toSet()
    }

    /**
     * A shortest sound path of [presented] as DER, leaf (its presented bytes) first and an anchor last, or null when
     * [walk] finds no key or the leaf is itself an anchor (decision step 2, which needs no path).
     */
    public fun path(presented: List<ByteArray>): List<ByteArray>? {
        if (presented.isEmpty()) return null
        val leaf = node(presented[0]) ?: return null
        if (leaf.bytesHash in anchors) return null
        val search = Search(presented, leaf, byName = false)
        var next = search.nearest(search.issuers) ?: return null
        val path = arrayListOf(presented[0], next.der)
        while (next.bytesHash !in anchors) {
            val distance = search.distances.getValue(next.bytesHash)
            val closer = search.graph.issuers(next).filter { search.distances[it.bytesHash] == distance - 1 }
            next = checkNotNull(search.nearest(closer)) { "a node at distance $distance has no issuer one closer" }
            path += next.der
        }
        return path
    }

    /**
     * One walk of [presented] from [leaf]: its [graph], the leaf's [issuers] within the depth bound, and [distances];
     * when [clean], over the certificates [listed] does not list; when [anyDer], over those not strict DER too.
     */
    private inner class Search(
        presented: List<ByteArray>,
        leaf: Node,
        byName: Boolean,
        clean: Boolean = false,
        anyDer: Boolean = false,
    ) {
        val graph: Graph
        val distances: Map<String, Int>
        val issuers: List<Node>

        /** The leaf's candidates whose link verifies, any distance from an anchor. */
        val verified: List<Node>

        init {
            val others = LinkedHashMap<String, Node>()
            for (der in presented.drop(1)) {
                // A candidate that is not strict DER is skipped, as the walker skips it (spec §9.2); the leaf never is.
                val n = node(der)?.takeIf { anyDer || it.strictDer } ?: continue
                if (n.bytesHash != leaf.bytesHash) others.putIfAbsent(n.bytesHash, anchors[n.bytesHash] ?: n)
            }
            graph = Graph(others.values.toList(), leaf, byName, clean)
            val maxDistance = MAX_DEPTH - 1 // [leaf, candidate, …, anchor] holds distance + 2 certificates
            verified = graph.candidates(leaf).filter { graph.verified(leaf, it) }
            distances = graph.distances(verified)
            issuers = verified.filter { (distances[it.bytesHash] ?: Int.MAX_VALUE) <= maxDistance }
        }

        /** The node of [nodes] nearest an anchor, ties by SPKI hash then bytes hash; null when [nodes] is empty. */
        fun nearest(nodes: List<Node>): Node? =
            nodes.minWithOrNull(
                compareBy<Node> { distances.getValue(it.bytesHash) }
                    .thenBy { it.spkiHash }
                    .thenBy { it.bytesHash },
            )
    }

    /**
     * The certificates of one walk: [presented] (without the leaf) and the anchors, minus those that repeat [leaf]'s
     * raw subject and SPKI, with verified edges memoised; [byName] relates by name only.
     */
    private inner class Graph(
        private val presented: List<Node>,
        private val leaf: Node,
        private val byName: Boolean,
        private val clean: Boolean,
    ) {
        private val memo = HashMap<Pair<String, String>, Boolean>()
        private val edges = HashMap<String, List<Node>>()

        fun candidates(child: Node): List<Node> {
            val store = anchors.values.filter { a -> presented.none { p -> p.bytesHash == a.bytesHash } }
            val preloaded = preload.values.filter { c -> presented.none { p -> p.bytesHash == c.bytesHash } }
            return (presented + store + preloaded).filter {
                it.bytesHash != child.bytesHash &&
                    it.isRelatedTo(child, byName) &&
                    !it.repeats(leaf) &&
                    !(clean && it.listed) &&
                    (it.isCa || it.bytesHash in anchors)
            }
        }

        // The walker's catch: every throwable but a fatal one, a VirtualMachineError other than StackOverflowError (§5.5).
        @Suppress("TooGenericExceptionCaught")
        fun verified(
            child: Node,
            candidate: Node,
        ): Boolean =
            memo.getOrPut(child.bytesHash to candidate.spkiHash) {
                try {
                    verifier.verify(child.tbsSigAlg, candidate.spki, child.tbs, child.signature) ==
                        VerifyResult.VERIFIED
                } catch (_: StackOverflowError) {
                    false
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Throwable) {
                    false
                }
            }

        fun issuers(child: Node): List<Node> =
            edges.getOrPut(child.bytesHash) {
                candidates(child).filter { verified(child, it) }
            }

        /**
         * The certificates reachable from [start] through non-anchors, by bytes hash, each with its fewest links from
         * [start] (0 for [start]), up to [max] links.
         */
        fun hops(
            start: Node,
            max: Int,
        ): Map<String, Int> {
            val hops = linkedMapOf(start.bytesHash to 0)
            val queue = ArrayDeque(listOf(start))
            while (queue.isNotEmpty()) {
                val n = queue.removeFirst()
                val h = hops.getValue(n.bytesHash)
                if (h == max || n.bytesHash in anchors) continue
                for (i in issuers(n)) {
                    if (i.bytesHash !in hops) {
                        hops[i.bytesHash] = h + 1
                        queue.addLast(i)
                    }
                }
            }
            return hops
        }

        /** Each certificate reachable from [start]'s distance (in links) to an anchor; unreachable ones are absent. */
        fun distances(start: List<Node>): Map<String, Int> {
            val reachable = LinkedHashMap<String, Node>()
            val queue = ArrayDeque(start)
            while (queue.isNotEmpty()) {
                val n = queue.removeFirst()
                if (reachable.putIfAbsent(n.bytesHash, n) != null || n.bytesHash in anchors) continue
                queue.addAll(issuers(n))
            }
            val children = HashMap<String, MutableList<Node>>()
            for (n in reachable.values) {
                if (n.bytesHash !in anchors) issuers(n).forEach { children.getOrPut(it.bytesHash) { ArrayList() } += n }
            }
            val distance = HashMap<String, Int>()
            val frontier = ArrayDeque(reachable.values.filter { it.bytesHash in anchors })
            frontier.forEach { distance[it.bytesHash] = 0 }
            while (frontier.isNotEmpty()) {
                val n = frontier.removeFirst()
                for (c in children[n.bytesHash].orEmpty()) {
                    if (c.bytesHash !in distance) {
                        distance[c.bytesHash] = distance.getValue(n.bytesHash) + 1
                        frontier.addLast(c)
                    }
                }
            }
            return distance
        }
    }

    // The stub is read when a node's listing is first asked, never at construction: the anchors and the preload are
    // read in the primary constructor, before the second one sets [listed].
    private fun node(der: ByteArray): Node? = CertSlice.of(der)?.let { Node(der, it, ::canonical) { listed(der) } }

    private fun canonical(name: ByteArray): String? =
        try {
            canonicalSubject(name)
        } catch (_: Exception) {
            null
        }

    /** One parsed certificate and the fields the walk reads, sliced by the kit's [CertSlice]. */
    private class Node(
        val der: ByteArray,
        p: CertSlice,
        canonical: (ByteArray) -> String?,
        isListed: () -> Boolean,
    ) {
        val listed: Boolean by lazy(isListed)
        val tbs: ByteArray = p.tbs
        val tbsSigAlg: ByteArray = p.tbsSigAlg
        val signature: ByteArray = p.signature
        val spki: ByteArray = p.spki
        val bytesHash: String = sha256(der).hex()
        val strictDer: Boolean = p.strictDer
        val spkiHash: String = sha256(spki).hex()
        val isCa: Boolean = jdkIsCa(der)
        private val spkiRaw = spki.hex()
        private val subjectRaw = p.subject.hex()
        private val issuerRaw = p.issuer.hex()
        private val subjectCanonical = canonical(p.subject)
        private val issuerCanonical = canonical(p.issuer)
        private val ski = p.ski?.hex()
        private val akiKeyId = p.akiKeyId?.hex()

        fun isRelatedTo(
            child: Node,
            byName: Boolean,
        ): Boolean =
            subjectRaw == child.issuerRaw ||
                (subjectCanonical != null && subjectCanonical == child.issuerCanonical) ||
                (!byName && ski != null && ski == child.akiKeyId)

        /** The same raw subject and raw SPKI as [other]: the walker's loop (RFC 4158 §5.2). */
        fun repeats(other: Node): Boolean = subjectRaw == other.subjectRaw && spkiRaw == other.spkiRaw
    }

    @RevoktTestingApi
    public companion object {
        /** Spec §5.1 Limits `MAX_DEPTH`: a path holds at most `MAX_DEPTH + 1` certificates including the terminal. */
        internal const val MAX_DEPTH: Int = 16

        /** The JDK's reading of [der]'s basicConstraints: `cA = TRUE`; false when absent or the JDK rejects [der]. */
        private fun jdkIsCa(der: ByteArray): Boolean =
            try {
                val x509 = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream())
                (x509 as X509Certificate).basicConstraints >= 0
            } catch (_: CertificateException) {
                false
            }

        /** Spec §3's JVM and Android canonicaliser: `X500Principal(der).getName(CANONICAL)`, null when it fails. */
        @JvmStatic
        public fun platformCanonicalSubject(name: ByteArray): String? =
            try {
                X500Principal(name).getName(X500Principal.CANONICAL)
            } catch (_: IllegalArgumentException) {
                null
            }
    }
}
