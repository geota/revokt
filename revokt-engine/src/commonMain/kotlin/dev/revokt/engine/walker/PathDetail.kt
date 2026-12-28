// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.DerClause
import dev.revokt.KeyabilityClause
import dev.revokt.NoIssuerReason
import dev.revokt.TerminalKind
import dev.revokt.WalkStats
import okio.ByteString

/**
 * How decision steps 1 to 6 reached a `Finding.Path` beyond its one reason (spec §5.1): the walker's counters and
 * detail, which the evaluation writes to its one `DEBUG` log line ([toString]) and the tests read, and nothing public
 * carries.
 *
 * - [walkerReason]: the walker's own `NoIssuerReason`, before the `UNSUPPORTED_ALGORITHM` label or `PLATFORM_ONLY`
 *   promotion; [keyabilityClause]: the first failing §9.2 clause of a leaf outside the keyability profile;
 *   [derClause]: the first failing strict-DER clause of a `NOT_DER` decision's leaf, or of the first certificate not
 *   strict DER on the path that remained.
 * - [reportedPathSha256s]: the reported path's DER hashes, leaf to terminal (the walker's path, else the fallback
 *   path), and [terminalKind], null when it is empty, else [terminal]: `ANCHOR`, or (M2) `PRELOAD` for a walk's
 *   preload-only path that step 6's fallback did not replace (§7.4 "The walk").
 * - [anchorSnapshotId]: the `AnchorSnapshot` the decision read, 0 when none was consulted.
 * - [usedFallback], [pathsFound] (1 when the decision found a path: step 2, the walk, or the fallback after a walk
 *   `NotFound`; else 0; after a re-walk the number of distinct paths found, the first walk's and those the re-walk
 *   completed, compared by their certificates' DER, onecrl.md §4), [candidatesDropped] (presented certificates the
 *   parser rejected, or whose read threw) and [walkStats] (the first walk's).
 * - [rewalkEnd] (M2): how step 8's re-walk ended, null when it did not run or threw (then `ENGINE_ERROR`).
 */
@Suppress("LongParameterList") // One parameter per field of the DEBUG line, each defaulted.
internal class PathDetail(
    val walkerReason: NoIssuerReason? = null,
    val keyabilityClause: KeyabilityClause? = null,
    val anchorSnapshotId: Long = 0,
    val usedFallback: Boolean = false,
    val pathsFound: Int = 0,
    val reportedPathSha256s: List<ByteString> = emptyList(),
    val candidatesDropped: Int = 0,
    val walkStats: WalkStats = WalkStats(0, 0),
    val derClause: DerClause? = null,
    val terminal: TerminalKind = TerminalKind.ANCHOR,
    val rewalkEnd: RewalkEnd? = null,
) {
    /** The reported path's terminal, null when there is no reported path. */
    val terminalKind: TerminalKind? get() = if (reportedPathSha256s.isEmpty()) null else terminal

    /** Every field, named, in declaration order: equality, hashing and [toString] (the `DEBUG` line) read this list. */
    private fun fields(): List<Pair<String, Any?>> =
        listOf(
            "walkerReason" to walkerReason,
            "keyabilityClause" to keyabilityClause,
            "derClause" to derClause,
            "terminalKind" to terminalKind,
            "anchorSnapshotId" to anchorSnapshotId,
            "usedFallback" to usedFallback,
            "pathsFound" to pathsFound,
            "reportedPathSha256s" to reportedPathSha256s.map { it.hex() },
            "candidatesDropped" to candidatesDropped,
            "walkStats" to walkStats,
            "rewalkEnd" to rewalkEnd,
        )

    /**
     * This detail after a re-walk that ended [end] (null when it threw: the evaluation's `ENGINE_ERROR` says so): the
     * reported path [reported] ending at [terminal], [pathsFound] paths.
     */
    fun rewalked(
        end: RewalkEnd?,
        pathsFound: Int,
        reported: List<ByteString>,
        terminal: TerminalKind,
        candidatesDropped: Int,
    ): PathDetail =
        PathDetail(
            walkerReason,
            keyabilityClause,
            anchorSnapshotId,
            usedFallback,
            pathsFound,
            reported,
            candidatesDropped,
            walkStats,
            derClause,
            terminal,
            end,
        )

    /** This detail once step 8 found no clean path beside certificates not strict DER, the first's [clause] (B177): no path. */
    fun notStrict(clause: DerClause?): PathDetail =
        PathDetail(
            walkerReason,
            keyabilityClause,
            anchorSnapshotId,
            usedFallback,
            pathsFound = 0,
            reportedPathSha256s = emptyList(),
            candidatesDropped,
            walkStats,
            clause,
            terminal,
            rewalkEnd,
        )

    override fun equals(other: Any?): Boolean = other is PathDetail && fields() == other.fields()

    override fun hashCode(): Int = fields().hashCode()

    override fun toString(): String = fields().joinToString { (name, value) -> "$name=$value" }
}
