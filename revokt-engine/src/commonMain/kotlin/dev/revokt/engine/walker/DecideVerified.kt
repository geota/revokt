// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.walker

import dev.revokt.AnchorSnapshot
import dev.revokt.ChainSource
import dev.revokt.DerClause
import dev.revokt.Finding
import dev.revokt.ParseReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.SignatureVerifier
import dev.revokt.TerminalKind
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.StrictDer
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * The decision for `EvaluationRequest.verifiedPath` (spec §4): the one path, leaf to anchor, is trusted without
 * re-verification, so no walk and no fallback run (`source = PLATFORM`, zero walk counters in the detail). The path is both the
 * reported path and the chain the exemptions see.
 *
 * - **Step 2, one-certificate paths only:** the caller's path does not make its leaf an anchor. A leaf byte-equal to
 *   an anchor of [snapshot] (the one read at entry, through [index]) is `FOUND`, keyed by its own SPKI, before step 3's
 *   keyability check, as decide's step 2 does; any other leaf is gated like every leaf (the maintainer's decision on
 *   #195). This and the path's root, whose origin the policy's condition asks for and which the distrust dates look for
 *   among the anchors ([asksRoot], spec §4.1, §4.2), are all that consults the snapshot, so `anchorSnapshotId` is
 *   [snapshot]'s id then and 0 for a longer path with neither. [verifier] is asked only about a root that is no anchor.
 * - **Strict DER** (§9.2): the path is the only one, so when any certificate on it is not strict DER, the leaf
 *   first, the decision is `NOT_DER` with that certificate's clause, as webpki and mozilla::pkix fail such a chain.
 * - **Step 3's leaf checks** run on the path's leaf: unparseable or over `MAX_CERT_BYTES` is `PARSE_FAILED`, outside
 *   the §9.2 keyability profile `PARSE_FAILED(PRODUCER_UNKEYABLE)` with its clause, never queried: from M2 (B139,
 *   B170) its path stays the reported path, with its anchor, so step 8's L1/L2 layer tests it as it tests step 4's;
 *   there is no re-walk. On an [mtcPath] the profile does not apply. The `MAX_PRESENTED` cut is over a
 *   presented chain that is walked, so it does not apply. The leaf carries `AlgorithmIdMismatch` at index 0 when its
 *   signature algorithms differ.
 * - **The leaf-issuer key** is the path's second certificate's SPKI hash, or the leaf's own for a one-certificate path
 *   (as step 2 and §5.1 step 4 do). When revokt cannot parse the second certificate there is no key, since step 7
 *   could not query under it, and the `FOUND` decision with no key is the boundary's error in `evaluate`, never a
 *   clean answer.
 */
internal fun decideVerified(
    path: List<ByteArray>,
    index: CandidateIndex,
    snapshot: AnchorSnapshot,
    asksRoot: Boolean,
    verifier: SignatureVerifier,
): PathDecision {
    require(path.isNotEmpty()) { "a verified path runs leaf to anchor: it is not empty" }
    val parses = arrayOfNulls<ParsedCertificate>(path.size)
    val base =
        Finding.Path
            .Builder()
            .source(ChainSource.PLATFORM)
    val snapshotId = verifiedAnchorSnapshotId(path, snapshot, asksRoot)
    val leafParse =
        when (val r = CertificateParser.parse(path[0])) {
            is CertificateParse.Failed -> {
                derViolation(path[0])?.let { return notDer(base, snapshotId, it, emptyList(), parses) }
                return parseFailed(base, snapshotId, r.reason, path, parses)
            }

            is CertificateParse.Parsed -> {
                r.certificate.also { parses[0] = it }
            }
        }
    val leaf = index.cert(leafParse)
    val findings =
        if (leaf.algorithmIdMismatch) {
            listOf(
                Finding.AlgorithmIdMismatch
                    .Builder()
                    .certIndex(0)
                    .build(),
            )
        } else {
            emptyList()
        }
    val issuers = path.drop(1).map { CertificateParser.parse(it) }
    val notStrict =
        StrictDer.firstViolation(leafParse)
            ?: issuers.withIndex().firstNotNullOfOrNull { (i, r) -> derViolation(r, path[i + 1]) }
    notStrict?.let { return notDer(base, snapshotId, it, findings, parses) }
    // Step 2: only a leaf that is an anchor by bytes in the snapshot read at entry skips the keyability check.
    val unkeyable = if (path.size == 1 && index.isAnchorBytes(leaf)) null else leaf.keyabilityClause
    // The exemptions see every certificate read, as they see a presented chain's. A leaf not read, and a path that is not
    // strict DER, returned above.
    issuers.forEachIndexed { i, r -> parses[i + 1] = (r as? CertificateParse.Parsed)?.certificate }
    val key = leafIssuerKey(leaf, issuers)
    // The L1/L2 layer tests the caller's path as given: the leaf, then each issuer this parse read (null where none).
    val certs = listOf(leaf) + issuers.map { r -> (r as? CertificateParse.Parsed)?.certificate?.let(MatchKeys::of) }
    val mtc = mtcPath(certs)
    val gated = unkeyable != null && !mtc
    // A leaf outside the keyability profile keeps the path for L1/L2, as step 4's does, and is never queried (B170).
    val keys = if (gated) emptyList() else listOfNotNull(key)
    val hashes = path.map { it.toByteString().sha256() }
    base
        .status(if (gated) PathStatus.PARSE_FAILED else PathStatus.FOUND)
        .reason(if (gated) parseReason(ParseReason.PRODUCER_UNKEYABLE) else null)
        .issuerSpkiSha256s(keys.map { it.toByteArray() })
        .anchorSha256(hashes.last().toByteArray())
    val detail =
        PathDetail(
            keyabilityClause = unkeyable,
            anchorSnapshotId = snapshotId,
            pathsFound = 1,
            reportedPathSha256s = hashes,
        )
    val queried = leaf.takeIf { !gated }
    val placed =
        lazy(LazyThreadSafetyMode.NONE) {
            placedAsRoot(parses.last()?.let(index::cert), index, verifier)
        }
    return PathDecision(
        base.build(),
        detail,
        keys,
        queried?.serial,
        queried?.scts.orEmpty(),
        findings,
        parses.toList(),
        certs,
        mtc = mtc,
        placed = { placed.value },
    )
}

/**
 * The verified path's leaf-issuer key: the SPKI hash of its second certificate ([issuers]' first), or the [leaf]'s own
 * for a one-certificate path; null when revokt cannot parse the second certificate.
 */
private fun leafIssuerKey(
    leaf: Cert,
    issuers: List<CertificateParse>,
): ByteString? {
    if (issuers.isEmpty()) return leaf.spkiHash
    val issuer = (issuers[0] as? CertificateParse.Parsed)?.certificate ?: return null
    return issuer.rawSpki().toByteString().sha256()
}

/** A `NOT_DER` decision for the verified path: no key, no reported path, nothing queried. */
private fun notDer(
    base: Finding.Path.Builder,
    snapshotId: Long,
    clause: DerClause,
    findings: List<Finding>,
    parses: Array<ParsedCertificate?>,
): PathDecision =
    PathDecision(
        base.status(PathStatus.NOT_DER).build(),
        PathDetail(derClause = clause, anchorSnapshotId = snapshotId),
        emptyList(),
        null,
        emptyList(),
        findings,
        parses.toList(),
    )

/**
 * A `PARSE_FAILED` decision for a verified leaf the parser rejects: no key, no reported path, nothing queried. The rest
 * of [path] is left to the L1/L2 layer (onecrl.md §4 "With no path"): it holds its own anchor, so no snapshot is read,
 * and it is ordered, so a certificate's issuer is the next one and nothing is verified.
 */
private fun parseFailed(
    base: Finding.Path.Builder,
    snapshotId: Long,
    reason: ParseReason,
    path: List<ByteArray>,
    parses: Array<ParsedCertificate?>,
): PathDecision =
    PathDecision(
        base
            .status(PathStatus.PARSE_FAILED)
            .reason(parseReason(reason))
            .build(),
        PathDetail(anchorSnapshotId = snapshotId),
        emptyList(),
        null,
        emptyList(),
        emptyList(),
        parses.toList(),
        unpathed = VerifiedUnpathed(path),
    )

/**
 * `anchorSnapshotId` on the verified-path route: [snapshot]'s id for a one-certificate path, whose leaf step 2 compares
 * with the snapshot's anchors, and for any path whose root a condition or the distrust dates ask about ([asksRoot]); 0 for
 * a longer path with neither, which consults no snapshot ([PathDetail.anchorSnapshotId]).
 */
internal fun verifiedAnchorSnapshotId(
    path: List<ByteArray>,
    snapshot: AnchorSnapshot,
    asksRoot: Boolean,
): Long = if (path.size == 1 || asksRoot) snapshot.id else 0
