// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktTestingApi

/**
 * One case of one row of the §9 walker fixture table (spec §9 "Walker fixtures"): `id | presented (ordered) |
 * snapshot | preload | verifier.unsupported | expected Walk | expected PathStatus / PathReason`. The verifier is the
 * §9.1 [SymVerifier] over [links] and [unsupported] ([verifier]). [pathStatus] and [pathReason] are the decision's in
 * the walker-only harness with the fallback disabled. The `Finding.Path` fields and the verdict are asserted by
 * revokt-engine's own tests. [preload] is M2's column (spec §7.4 "The walk"): the preload certificates the walk's
 * candidate index holds after the anchors and the presented certificates, empty in every row before (at).
 *
 * [walk] is the expected Walk column as a string, since revokt's `Walk` is internal, in this fixed grammar (test-plan
 * §9; `WalkColumn` renders and parses it):
 *
 * ```
 * column  = head *(" " field)
 * head    = "Found" ["(" label *("→" label) ")"] / "NotFound(" reason ")" / "Budget"
 * field   = "leafKey=" 64hex / "unsupportedOids=[" oid *("," oid) "]" / "verifications=" n
 *         / "maxVerifications=" n / "candidatesExplored=" n
 * ```
 *
 * Fields appear at most once and in that order; `leafKey` (lowercase hex SHA-256 of the leaf issuer's SPKI) only on
 * `Found`; `unsupportedOids` sorted and only when not empty; `reason` a `PathReason` of status `NO_ISSUER`, the
 * walker's reason; a count a decimal without leading zeros, `maxVerifications` an upper bound. A `Found` path lists
 * the row's certificates leaf first by [label], each label naming exactly one of the certificates of [presented],
 * [snapshot] and [preload]. Its terminal is implied: `ANCHOR` when its last certificate is in [snapshot], else
 * (M2) `PRELOAD`, a preload certificate through which the walk reached no anchor.
 *
 * [labels] names the row's certificates, those of [presented], [snapshot] and [preload]: the lowercase-hex SHA-256 of
 * a certificate's DER to its label. A certificate without one (a generated world's) is named by its first 8 hex digits
 * ([label]).
 */
@Suppress("LongParameterList") // One parameter per column of the §9 walker schema.
public class RecordedFixture internal constructor(
    public val id: String,
    public val variant: String,
    presented: List<ByteArray>,
    snapshot: List<ByteArray>,
    preload: List<ByteArray>,
    links: Set<Pair<CertId, KeyId>>,
    labels: Map<String, String>,
    public val walk: String,
    public val pathStatus: PathStatus,
    public val pathReason: PathReason?,
) {
    /** The verifier's startup probe: the §9.1 generator's unsupported OIDs, the same in every row. */
    @OptIn(RevoktTestingApi::class)
    public val unsupported: Set<String> get() = SymOids.UNSUPPORTED

    /** The links the row's verifier answers `VERIFIED` for. */
    public val links: Set<Pair<CertId, KeyId>> = links.toSet()

    private val presentedDer = presented.map { it.copyOf() }
    private val snapshotDer = snapshot.map { it.copyOf() }
    private val preloadDer = preload.map { it.copyOf() }

    /** The lowercase-hex SHA-256 of each of the row's certificates' DER, [presented], [snapshot] and [preload], once each. */
    private val rowHashes: Set<String> = (presentedDer + snapshotDer + preloadDer).map { sha256(it).hex() }.toSet()

    /** The labels of the row's certificates, [presented], [snapshot] and [preload] only, by the SHA-256 of DER. */
    public val labels: Map<String, String> = labels.filterKeys { it in rowHashes }

    init {
        @OptIn(RevoktTestingApi::class)
        val path = WalkColumn.parse(walk).path.orEmpty()
        require(pathReason == null || pathReason.status == pathStatus) { "$this: $pathReason explains no $pathStatus" }
        for (label in path) {
            val named = rowHashes.count { labelOf(it) == label }
            require(named == 1) { "$this: path label $label names $named of the row's certificates, not exactly one" }
        }
    }

    /** The presented chain, leaf first, as DER (copies). */
    public val presented: List<ByteArray> get() = presentedDer.map { it.copyOf() }

    /** The anchor snapshot as DER (copies). */
    public val snapshot: List<ByteArray> get() = snapshotDer.map { it.copyOf() }

    /** M2's preload column (spec §7.4) as DER (copies), in the order the candidate index is given it. */
    public val preload: List<ByteArray> get() = preloadDer.map { it.copyOf() }

    /** The row's verifier: [links] verify, [unsupported] is the startup probe. */
    public fun verifier(): SymVerifier = SymVerifier(links, unsupported)

    /** The label of the certificate whose DER is [der], or the first 8 hex digits of its SHA-256. */
    public fun label(der: ByteArray): String = labelOf(sha256(der).hex())

    private fun labelOf(hash: String): String = labels[hash] ?: hash.take(8)

    override fun equals(other: Any?): Boolean =
        other is RecordedFixture &&
            id == other.id &&
            variant == other.variant &&
            sameBytes(presentedDer, other.presentedDer) &&
            sameBytes(snapshotDer, other.snapshotDer) &&
            sameBytes(preloadDer, other.preloadDer) &&
            unsupported == other.unsupported &&
            links == other.links &&
            labels == other.labels &&
            walk == other.walk &&
            pathStatus == other.pathStatus &&
            pathReason == other.pathReason

    override fun hashCode(): Int =
        listOf(
            id,
            variant,
            presentedDer.map { it.contentHashCode() },
            snapshotDer.map { it.contentHashCode() },
            preloadDer.map { it.contentHashCode() },
            unsupported,
            links,
            labels,
            walk,
            pathStatus,
            pathReason,
        ).hashCode()

    override fun toString(): String = "walker ($id)${if (variant.isEmpty()) "" else " $variant"}"
}

private fun sameBytes(
    a: List<ByteArray>,
    b: List<ByteArray>,
): Boolean = a.size == b.size && a.indices.all { a[it].contentEquals(b[it]) }
