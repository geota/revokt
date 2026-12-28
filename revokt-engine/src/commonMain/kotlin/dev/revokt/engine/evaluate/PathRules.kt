// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.DistrustCondition
import dev.revokt.KeyAlgorithm
import dev.revokt.TerminalKind
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.walker.AnchorOrigins
import okio.ByteString

/**
 * The path rules one policy has in force (spec §4 "Path aggregation"): [evidence], each L1/L2 dataset with a
 * generation, and the policy's [condition] with the [origins] it asks about a root.
 */
internal class PathRules(
    val evidence: Map<Dataset, PathEvidence>,
    val condition: DistrustCondition? = null,
    val origins: AnchorOrigins = AnchorOrigins.NONE,
) {
    /** Whether no path rule is in force, so there is nothing to test. */
    val none: Boolean get() = evidence.isEmpty() && condition == null
}

/** One certificate the condition distrusts, by its DER hash [cert], with its [key] and place on the path. */
internal data class Distrusted(
    val cert: ByteString,
    val key: KeyAlgorithm,
    val isIssuer: Boolean,
)

/**
 * What a condition says about one path (spec §4.1 "On a path"): the certificates it distrusts ([hits]) and whether the
 * test was [complete]. Both can be true of one path: a hit stands beside what could not be tested.
 */
internal class ConditionAnswer(
    val hits: Set<Distrusted>,
    /** The path is in date, and every position on it has an answer. */
    val complete: Boolean,
    /** A certificate or key on the path could not be read, and the condition can distrust one in its position. */
    val unread: Boolean,
    /** The leaf is distrusted whatever the root is, so on every path. */
    val leafAlways: Boolean,
) {
    companion object {
        /** Without a condition: nothing distrusted, nothing left open. */
        val NO_CONDITION: ConditionAnswer =
            ConditionAnswer(emptySet(), complete = true, unread = false, leafAlways = false)

        /** A test that failed. */
        val FAILED: ConditionAnswer = ConditionAnswer(emptySet(), complete = false, unread = true, leafAlways = false)
    }
}

/**
 * [condition] asked about each certificate of [path]. The root's origin is that of the path's last certificate when it
 * is an anchor, and unknown when it is a preload certificate, whose own issuers are missing from the path.
 */
internal fun ask(
    condition: DistrustCondition,
    origins: AnchorOrigins,
    path: FoundPath,
): ConditionAnswer {
    val anchored = path.terminal == TerminalKind.ANCHOR
    val isSystem = if (anchored) origins.of(path.certs.last()).isSystem else null
    val hits = LinkedHashSet<Distrusted>()
    var unread = false
    for ((index, cert) in path.certs.withIndex()) {
        val isIssuer = index > 0
        val key = cert?.algorithm
        when {
            key == null -> unread = unread || condition.distrustsAny(isIssuer, isSystem)
            condition.distrusts(key, isIssuer, isSystem) -> hits += Distrusted(cert.bytesHash, key, isIssuer)
        }
    }
    val leafKey = path.certs.first()?.algorithm
    return ConditionAnswer(
        hits,
        complete = path.inDate && !unread && (anchored || !condition.distrustsAny(isIssuer = true, isSystem = null)),
        unread = unread,
        leafAlways =
            leafKey != null &&
                listOf(
                    true,
                    false,
                ).all { condition.distrusts(leafKey, isIssuer = false, isSystem = it) },
    )
}
