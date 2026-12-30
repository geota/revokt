// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.CtStatus
import dev.revokt.CtUnjudged
import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.ct.CtLogList
import dev.revokt.engine.ct.SctFixtures
import dev.revokt.engine.ct.SctFixtures.onPath
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.walker.AnchorOrigins
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.RootIdentity

/** Decisions and snapshots for the CT layer (spec §5.7 "The decision"). */
internal object CtFixtures {
    /** What a path ends at. */
    enum class Root { SHIPPED, ADDED, UNKNOWN, PRELOAD }

    /** The platform ships one of these roots, the snapshot trusts one more, and [Root.UNKNOWN]'s is in neither. */
    val origins: AnchorOrigins =
        AnchorOrigins.over(
            setOf(RootIdentity.of(onPath(Root.SHIPPED.name)) { null }),
            // The preload certificate is an anchor too, which must not make it an added root.
            listOf(Root.SHIPPED, Root.ADDED, Root.PRELOAD).map { onPath(it.name) },
            complete = true,
        ) { null }

    /** [leaf] under an issuer with the key [issuer] and [root]. */
    fun path(
        leaf: ParsedCertificate?,
        root: Root = Root.SHIPPED,
        issuer: PathMatchCertificate? = onPath("issuer"),
        mtc: Boolean = false,
        parses: List<ParsedCertificate?> = listOf(leaf),
    ): PathDecision {
        val certs = listOf(onPath("leaf"), issuer, onPath(root.name))
        val keys = listOf(key(1))
        return PathDecision(
            path =
                Finding.Path
                    .Builder()
                    .status(PathStatus.FOUND)
                    .source(ChainSource.RECONSTRUCTED)
                    .issuerSpkiSha256s(keys.map { it.toByteArray() })
                    .anchorCertSha256(certs.last()?.bytesHash?.toByteArray())
                    .build(),
            detail =
                PathDetail(
                    reportedPathSha256s = certs.map { it?.bytesHash ?: key(9) },
                    terminal = if (root == Root.PRELOAD) TerminalKind.PRELOAD else TerminalKind.ANCHOR,
                ),
            issuerKeys = keys,
            serial = byteArrayOf(1),
            scts = emptyList(),
            findings = emptyList(),
            parses = parses,
            reportedPath = certs,
            mtc = mtc,
        )
    }

    /** A `CT_LOGS` generation holding [list], last verified [ageMillis] ago; none when [list] is null. */
    fun logs(
        list: CtLogList? = SctFixtures.list,
        ageMillis: Long = 0,
        pending: Boolean = false,
    ): DatasetGeneration =
        if (list == null) {
            noGeneration(pending)
        } else {
            noGeneration(pending).copy(
                generationId = "1",
                freshness = Freshness.LAST_VERIFIED_POLL,
                sourceTimestampMillis = SctFixtures.NOW - ageMillis,
                signedTimestampMillis = 1,
                ctLogs = list,
            )
        }

    /** A snapshot with a CRLite generation, [logs] for `CT_LOGS` when there is a source of it, and [others]. */
    fun withLogs(
        logs: DatasetGeneration? = logs(),
        vararg others: Pair<Dataset, DatasetGeneration>,
    ): GenerationSnapshot =
        GenerationSnapshot(
            EPOCH,
            snapshot().datasets + listOfNotNull(logs?.let { Dataset.CT_LOGS to it }) + others,
        )

    /** The verdict's CT finding; null when there is none. */
    fun ct(v: Verdict): Finding.Ct? = v.findings.filterIsInstance<Finding.Ct>().singleOrNull()

    fun finding(
        status: CtStatus,
        vararg unjudged: CtUnjudged,
    ): Finding.Ct =
        Finding.Ct
            .Builder()
            .status(status)
            .unjudged(unjudged.toSet())
            .build()
}
