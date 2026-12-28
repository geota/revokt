// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.generation

import dev.revokt.Dataset
import dev.revokt.Rule
import dev.revokt.engine.walker.PathMatchCertificate

/**
 * One L1/L2 dataset's loaded generation as the path layer reads it (onecrl.md §4): which of its records hit one
 * certificate of a found path. The dataset's loader publishes it on the generation's [DatasetGeneration] (the denylist
 * at start, OneCRL and the CRLSet when they install or load), so it is replaced with its generation and kept by every
 * republication that keeps the generation. The handshake path reads it, so an implementation is immutable and does no
 * I/O; a throw is the catch boundary's.
 */
internal fun interface PathEvidence {
    /**
     * The records that hit `path[index]`, each once, as their record ids (null for a hit with no record id, as the
     * denylist's); empty for no hit. [path] is a found path from the leaf to its terminal, with the bytes the path
     * holds, as match keys. The certificate at [index] is available; a null elsewhere marks an unavailable certificate, not a gap to
     * skip. Only the entry immediately after [index] can be the parent (crlset.md's serial clause).
     */
    fun hits(
        path: List<PathMatchCertificate?>,
        index: Int,
    ): List<String?>

    /**
     * The records that hit [cert], a certificate of a decision with no path (onecrl.md §4 "With no path"), as [hits]
     * gives them. No order says which certificate issued it, so a dataset with a clause on the parent (the CRLSet's
     * serials) asks [anyIssuer] whether any certificate that may have issued [cert] satisfies it; the predicate is asked
     * first, since the other half may verify a signature. For the others a path of [cert] alone says all.
     */
    fun hitsWithoutPath(
        cert: PathMatchCertificate,
        anyIssuer: ((PathMatchCertificate) -> Boolean) -> Boolean,
    ): List<String?> = hits(listOf(cert), 0)
}

/**
 * The path-level evidence rule each L1/L2 dataset fires (onecrl.md §1: `DENYLIST` is L1, `ONECRL` and `CRLSET` are
 * L2), in `Rule.PRECEDENCE` order. Exactly these datasets carry a [PathEvidence] whenever they have a generation.
 */
internal val PATH_LAYER_RULES: Map<Dataset, Rule> =
    linkedMapOf(
        Dataset.DENYLIST to Rule.DENYLIST,
        Dataset.ONECRL to Rule.ONECRL,
        Dataset.CRLSET to Rule.CRLSET,
    )
