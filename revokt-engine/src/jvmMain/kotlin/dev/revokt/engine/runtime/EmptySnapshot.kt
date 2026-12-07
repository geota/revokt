// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot

/**
 * A generation snapshot at [epoch] with no generation (spec §3, §8): `CRLITE` [pending] or not when [crlite] (a CRLite
 * source is configured), no dataset otherwise, and each of [others], the source's other datasets (§7.1 "Datasets in
 * one sync"), likewise. The runtime's before its start task, after `close()`, and `resetState()`'s when no local source
 * yields a generation.
 */
internal fun emptySnapshot(
    crlite: Boolean,
    pending: Boolean,
    epoch: Long,
    others: Collection<Dataset> = emptyList(),
): GenerationSnapshot =
    GenerationSnapshot(
        epoch,
        (listOf(Dataset.CRLITE).filter { crlite } + others).associateWith {
            DatasetGeneration(null, null, false, null, null, pending, false)
        },
        null,
    )
