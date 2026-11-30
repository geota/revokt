// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktTestingApi

/**
 * One case of one row of the §9 walker fixture table (spec §9 "Walker fixtures"): `id | presented (ordered) |
 * snapshot | preload | verifier.unsupported | expected Walk | expected PathStatus / PathReason`. The verifier is the
 * §9.1 [SymVerifier] over [links] and [unsupported] ([verifier]). [walk] is the expected Walk column as a string, in
 * the grammar [WalkColumn] defines, since revokt's `Walk` is internal. [pathStatus] and [pathReason] are the decision's
 * in the walker-only harness with the fallback disabled. The `Finding.Path` fields and the verdict are asserted by
 * revokt-engine's own tests. [preload] is M2's column (spec §7.4), empty in every row.
 *
 * [labels] names the row's certificates for messages and paths: the lowercase-hex SHA-256 of a certificate's DER to
 * its label. A certificate without one (a generated world's) is named by its first 8 hex digits ([label]).
 */
public class RecordedFixture internal constructor(
    public val id: String,
    public val variant: String,
    presented: List<ByteArray>,
    snapshot: List<ByteArray>,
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

    /** Each certificate's label, by the lowercase-hex SHA-256 of its DER. */
    public val labels: Map<String, String> = labels.toMap()

    private val presentedDer = presented.map { it.copyOf() }
    private val snapshotDer = snapshot.map { it.copyOf() }

    init {
        @OptIn(RevoktTestingApi::class)
        WalkColumn.parse(walk)
        require(pathReason == null || pathReason.status == pathStatus) { "$this: $pathReason explains no $pathStatus" }
    }

    /** The presented chain, leaf first, as DER (copies). */
    public val presented: List<ByteArray> get() = presentedDer.map { it.copyOf() }

    /** The anchor snapshot as DER (copies). */
    public val snapshot: List<ByteArray> get() = snapshotDer.map { it.copyOf() }

    /** M2's preload column (spec §7.4): empty. */
    public val preload: List<ByteArray> get() = emptyList()

    /** The row's verifier: [links] verify, [unsupported] is the startup probe. */
    public fun verifier(): SymVerifier = SymVerifier(links, unsupported)

    /** The label of the certificate whose DER is [der], or the first 8 hex digits of its SHA-256. */
    public fun label(der: ByteArray): String = sha256(der).hex().let { labels[it] ?: it.take(8) }

    override fun equals(other: Any?): Boolean =
        other is RecordedFixture &&
            id == other.id &&
            variant == other.variant &&
            sameBytes(presentedDer, other.presentedDer) &&
            sameBytes(snapshotDer, other.snapshotDer) &&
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
            unsupported,
            links,
            labels,
            walk,
            pathStatus,
            pathReason,
        ).hashCode()

    override fun toString(): String = "walker ($id)${if (variant.isEmpty()) "" else " $variant"}"

    public companion object {
        /** The `PathStatus` a row's [walk] implies with the fallback disabled: a row states it when it differs. */
        @RevoktTestingApi
        @JvmStatic
        public fun statusOf(walk: WalkColumn): PathStatus =
            when (walk.kind) {
                WalkColumn.Kind.FOUND -> PathStatus.FOUND
                WalkColumn.Kind.NOT_FOUND -> PathStatus.NO_ISSUER
                WalkColumn.Kind.BUDGET -> PathStatus.PATH_BUDGET_EXCEEDED
            }

        /** The `PathReason` a row's [walk] implies with the fallback disabled: a row states it when it differs. */
        @RevoktTestingApi
        @JvmStatic
        public fun reasonOf(walk: WalkColumn): PathReason? =
            when (walk.kind) {
                WalkColumn.Kind.FOUND -> null
                WalkColumn.Kind.NOT_FOUND -> walk.reason
                WalkColumn.Kind.BUDGET -> PathReason.EXPLORATION_BUDGET
            }

        private fun sameBytes(
            a: List<ByteArray>,
            b: List<ByteArray>,
        ): Boolean = a.size == b.size && a.indices.all { a[it].contentEquals(b[it]) }
    }
}
