// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.engine.generation.DatasetGeneration

/** The bundled denylist, `/revokt/denylist.json` (onecrl.md §3 "Loading"). */
internal object DenylistLoader : BundledLoader<DenylistFile>(Dataset.DENYLIST, "revokt/denylist.json") {
    override fun parse(
        bytes: ByteArray,
        maxBytes: Long,
    ): DenylistFile = DenylistFile.parse(bytes, maxBytes)

    override fun describe(file: DenylistFile): String = "denylist ${file.date} (${file.spkiSha256.size} SPKIs)"

    /**
     * [file] as the `DENYLIST` generation (onecrl.md §3): `generationId` its `date`, `sourceTimestampMillis` that date at
     * 00:00 UTC, `ARTIFACT_DATE`, not from a seed, no seed format, not pending, the file its own
     * [DatasetGeneration.pathEvidence].
     */
    override fun generation(file: DenylistFile): DatasetGeneration =
        DatasetGeneration(
            generationId = file.date,
            freshness = Freshness.ARTIFACT_DATE,
            fromSeed = false,
            sourceTimestampMillis = file.dateMillis,
            seedFormat = null,
            pending = false,
            staleGateOpen = false,
            pathEvidence = file,
        )
}
