// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.canonicalSubject
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.ParsedCertificate
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * The walker's candidate source for one anchor snapshot (spec §5.1 declarations and deferral rule), built once and
 * shared by every handshake on it. The store is [store]: the snapshot's certificates that revokt's parser reads, exact
 * byte duplicates removed, so an anchor the parser drops never matches (decision step 2). It is indexed by raw subject,
 * canonical subject and SKI; the presented chain (at most `MAX_PRESENTED` certificates) is an argument, scanned linearly.
 *
 * [preload] (M2, spec §7.4 "The walk") is the store's second candidate set, Mozilla's preload certificates, injected
 * as DER: those the parser reads and that are strict DER (§9.2; the preload set leaves the others out), in the order
 * given, without an exact-byte duplicate of an anchor or of an earlier preload certificate. It is indexed as the
 * anchors are. A preload certificate is a candidate, never a terminal by itself: [reconstruct] continues from it.
 * The parsed and indexed preload is a [PreloadCandidates], built once per preload set and shared by every index that
 * holds it ([withPreload], §7.4 "The preload set"), so republishing an index over a new set parses no anchor again
 * and one set is held once, however many trust managers hold it.
 *
 * A candidate is **related** to a child when its subject equals the child's issuer as raw bytes or under the
 * canonicaliser, or its SKI equals the child's AKI `keyIdentifier`; a child whose AKI has no `keyIdentifier` (the
 * issuer-and-serial form) or a candidate without an SKI is matched by name only. Nothing is excluded for a property it
 * shares with another candidate: only certificates in `seen` and exact byte duplicates are skipped.
 *
 * Only related certificates are candidates; one that is not related is never one, at any depth (as webpki and
 * mozilla::pkix offer only name-matched issuers). [canonicaliser] defaults to §3's [canonicalSubject]; a
 * `PlatformTrust` override is passed here, and [cert] applies it to presented certificates so both sides of the
 * canonical test use the same function.
 */
internal class CandidateIndex private constructor(
    private val anchorPart: AnchorPart,
    /** The shared preload part, null when this index holds no preload set. */
    val preloadPart: PreloadCandidates?,
) {
    constructor(
        anchors: List<ByteArray>,
        canonicaliser: (ByteArray) -> String? = ::canonicalSubject,
        preload: List<ByteArray> = emptyList(),
    ) : this(
        AnchorPart(anchors, canonicaliser),
        if (preload.isEmpty()) null else PreloadCandidates(preload, canonicaliser),
    )

    internal val canonicaliser: (ByteArray) -> String? get() = anchorPart.canonicaliser

    /** The parsed anchors in snapshot order, each exact-byte duplicate after the first removed. */
    val store: List<Cert> get() = anchorPart.store

    /** The parsed, strict-DER preload certificates in the order given, without an anchor's or an earlier one's bytes. */
    val preload: List<Cert> get() = preloadPart?.certs?.filter { it.bytesHash !in anchorBytes } ?: emptyList()

    private val anchorBytes: Set<ByteString> get() = anchorPart.bytes

    /** Whether the store holds a certificate that is not strict DER, which the walker skips (§9.2). */
    val hasNotStrictDer: Boolean get() = anchorPart.hasNotStrictDer

    /**
     * This index's anchors with [preload] as its preload in place of its own, sharing the parsed anchors, so nothing is
     * parsed again (spec §7.4 "The preload set": no anchor is read again). [preload] must have been built under this
     * index's canonicaliser.
     */
    fun withPreload(preload: PreloadCandidates?): CandidateIndex = CandidateIndex(anchorPart, preload)

    /** The anchors' part, parsed and indexed once per anchor snapshot. */
    private class AnchorPart(
        anchors: List<ByteArray>,
        val canonicaliser: (ByteArray) -> String?,
    ) {
        val store: List<Cert>
        val bytes: Set<ByteString>
        val hasNotStrictDer: Boolean
        val groups: Groups

        init {
            val unique = LinkedHashMap<ByteString, Cert>()
            for (der in anchors) {
                val parsed = CertificateParser.parse(der) as? CertificateParse.Parsed ?: continue
                val c = Cert.of(parsed.certificate, canonicaliser)
                unique.getOrPut(c.bytesHash) { c }
            }
            store = unique.values.toList()
            bytes = unique.keys
            hasNotStrictDer = store.any { !it.strictDer }
            groups = Groups(store)
        }
    }

    /** [p] as a [Cert] under this index's canonicaliser. */
    fun cert(p: ParsedCertificate): Cert = Cert.of(p, canonicaliser)

    /**
     * The candidates related to [child], minus [seen] (bytes hashes), each exact-byte duplicate once at its earliest
     * position. At every depth the store's anchors come first, then the presented certificates by index, then (M2) the
     * [preload] certificates: Firefox's order (NSSCertDBTrustDomain::FindIssuer offers root-store candidates before the
     * others), so the reported path, the first found, does not depend on the order the server presents, and a preloaded
     * copy of a presented certificate is yielded at its presented position (§5.1 deferral rule). Within the anchors, and
     * within the preload: raw-name matches, then canonical-name matches, then SKI matches; within each group the
     * candidates whose key family is compatible with `child.tbsSigOid` first, each part by bytesHash. Lazy: a walker
     * that stops early (a found path, the spent budget) never pays for the rest of a large group. The sequence reads
     * [presented] and [seen] as it is iterated, so the caller must not mutate either while iterating it.
     */
    fun related(
        presented: List<Cert>,
        child: Cert,
        seen: Set<ByteString>,
    ): Sequence<Cert> {
        val fromPresented = presented.asSequence().filter { isRelated(it, child) }
        val candidates = anchorPart.groups.related(child) + fromPresented
        return distinct(if (preloadPart == null) candidates else candidates + preloadPart.groups.related(child), seen)
    }

    fun isAnchorBytes(c: Cert): Boolean = c.bytesHash in anchorBytes

    /** Whether an anchor has [c]'s name and key ([RootIdentity]), whatever its other bytes are. */
    fun holdsRoot(c: PathMatchCertificate): Boolean =
        store.any {
            it.spkiHash == c.spkiHash && RootIdentity.of(
                it,
                canonicaliser,
            ) == RootIdentity.of(c, canonicaliser)
        }

    /**
     * Whether [c]'s bytes are a [preload] certificate's, wherever [related] yielded it (spec §5.1 invariant: "found in
     * Mozilla's signed preload by Mozilla's bytes"); never for an anchor's bytes, which the preload drops.
     */
    fun isPreloadBytes(c: Cert): Boolean =
        preloadPart != null && c.bytesHash in preloadPart.bytes && c.bytesHash !in anchorBytes

    /** Whether [candidate] is related to [child], as the class doc says. */
    fun isRelated(
        candidate: Cert,
        child: Cert,
    ): Boolean =
        candidate.subjectRaw.contentEquals(child.issuerRaw) ||
            (candidate.canonicalSubject != null && candidate.canonicalSubject == child.canonicalIssuer) ||
            (candidate.ski != null && child.akiKeyId != null && candidate.ski.contentEquals(child.akiKeyId))

    /** [candidates] without [seen] and without bytes already yielded; a fresh filter per iteration. */
    private fun distinct(
        candidates: Sequence<Cert>,
        seen: Set<ByteString>,
    ): Sequence<Cert> =
        Sequence {
            val yielded = HashSet<ByteString>()
            candidates.filter { it.bytesHash !in seen && yielded.add(it.bytesHash) }.iterator()
        }

    /** One certificate set, the anchors or the preload, indexed by raw subject, canonical subject and SKI. */
    internal class Groups(
        certs: List<Cert>,
    ) {
        private val bySubjectRaw: Map<ByteString, Group>
        private val bySubjectCanonical: Map<String, Group>
        private val bySki: Map<ByteString, Group>

        init {
            val sorted = certs.sortedBy { it.bytesHash }
            bySubjectRaw = sorted.groupByNotNull { it.subjectRaw.toByteString() }
            bySubjectCanonical = sorted.groupByNotNull { it.canonicalSubject }
            bySki = sorted.groupByNotNull { it.ski?.toByteString() }
        }

        /** The certificates related to [child]: raw-name, then canonical-name, then SKI matches, each group by family. */
        fun related(child: Cert): Sequence<Cert> =
            sequence {
                val family = KeyFamily.ofSignature(child.tbsSigOid)
                val groups =
                    listOf(
                        bySubjectRaw[child.issuerRaw.toByteString()],
                        child.canonicalIssuer?.let { bySubjectCanonical[it] },
                        child.akiKeyId?.let { bySki[it.toByteString()] },
                    )
                for (group in groups) if (group != null) yieldAll(group.ordered(child.tbsSigOid, family))
            }

        private fun <K> List<Cert>.groupByNotNull(key: (Cert) -> K?): Map<K, Group> =
            mapNotNull { c ->
                key(c)?.let { it to c }
            }.groupBy({ it.first }, { it.second }).mapValues { Group(it.value) }
    }

    /**
     * One group (certificates sharing a raw subject, a canonical subject or an SKI), sorted by bytesHash, with its
     * family-compatible-first order precomputed at build for every signature class it can meet: an unknown signature
     * (the group as it is), RSA, EC, and for EdDSA, ML-DSA, SLH-DSA and composite ML-DSA each key OID in the group plus
     * "none matches".
     */
    private class Group(
        private val all: List<Cert>,
    ) {
        private val rsa = order("", KeyFamily.RSA)
        private val ec = order("", KeyFamily.EC)

        // For a same-OID family only the key OID decides, and a signature OID no key here carries leaves the UNKNOWN keys.
        private val noSameOid = order("", KeyFamily.EDDSA)
        private val bySameOid: Map<String, List<Cert>> =
            all
                .filter {
                    it.keyFamily != KeyFamily.UNKNOWN && it.keyFamily != KeyFamily.RSA &&
                        it.keyFamily != KeyFamily.EC
                }.map { it.keyOid }
                .distinct()
                .associateWith { order(it, KeyFamily.ofSignature(it)) }

        fun ordered(
            signatureOid: String,
            family: KeyFamily,
        ): List<Cert> =
            when (family) {
                KeyFamily.UNKNOWN -> all
                KeyFamily.RSA -> rsa
                KeyFamily.EC -> ec
                else -> bySameOid[signatureOid] ?: noSameOid
            }

        private fun order(
            signatureOid: String,
            family: KeyFamily,
        ): List<Cert> {
            val (compatible, incompatible) = all.partition { KeyFamily.compatible(it, signatureOid, family) }
            return compatible + incompatible
        }
    }
}
