// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot

/**
 * A generation snapshot at [epoch] with no generation (spec §3, §8): `CRLITE` [pending] or not when [crlite] (a CRLite
 * source is configured), no dataset otherwise. The runtime's before its start task, after `close()`, and
 * `resetState()`'s when no local source yields a generation.
 */
internal fun emptySnapshot(
    crlite: Boolean,
    pending: Boolean,
    epoch: Long,
): GenerationSnapshot =
    GenerationSnapshot(
        epoch,
        if (crlite) {
            mapOf(
                Dataset.CRLITE to DatasetGeneration(null, null, false, null, null, pending, false),
            )
        } else {
            emptyMap()
        },
        null,
    )
