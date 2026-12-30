// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.distrust

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.engine.denylist.BundledLoader
import dev.revokt.engine.generation.DatasetGeneration

/** The bundled distrust dates, `/revokt/distrust.json` (onecrl.md §3 "Loading"). */
internal object DistrustLoader : BundledLoader<DistrustFile>(Dataset.DISTRUST_AFTER, "revokt/distrust.json") {
    override fun parse(
        bytes: ByteArray,
        maxBytes: Long,
    ): DistrustFile = DistrustFile.parse(bytes, maxBytes)

    override fun describe(file: DistrustFile): String = "distrust dates ${file.date} (${file.anchors.size} roots)"

    /**
     * [file] as the `DISTRUST_AFTER` generation (onecrl.md §3): `generationId` its `date`, `sourceTimestampMillis` that date at
     * 00:00 UTC, `ARTIFACT_DATE`, not from a seed, no seed format, not pending, the file its own
     * [DatasetGeneration.dates].
     */
    override fun generation(file: DistrustFile): DatasetGeneration =
        DatasetGeneration(
            generationId = file.date,
            freshness = Freshness.ARTIFACT_DATE,
            fromSeed = false,
            sourceTimestampMillis = file.dateMillis,
            seedFormat = null,
            pending = false,
            staleGateOpen = false,
            dates = file,
        )
}
