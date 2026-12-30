// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.engine.distrust.DistrustFile
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.walker.MatchKeys
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.testing.FixtureCert

/** The second [this] is valid from. */
internal val FixtureCert.issuedAt: Long get() = requireNotNull(WalkerCerts.cert(der).notBefore) / 1_000

/** A distrust file that trusts each root's key up to the second beside it, read as the loader reads one. */
internal fun distrustFile(vararg dates: Pair<FixtureCert, Long>): DistrustFile {
    val entries =
        dates
            .associate { (root, second) ->
                MatchKeys.of(WalkerCerts.parse(root.der)).spkiHash.hex() to second
            }.toSortedMap()
            .map { (key, second) ->
                """{"spkiSha256":"$key","distrustAfter":$second}"""
            }
    return DistrustFile.parse(
        """{"distrustFormat":1,"date":"2027.01.04","inputs":[],"anchors":[${entries.joinToString(",")}]}"""
            .encodeToByteArray(),
    )
}

internal fun DistrustFile.generation(): DatasetGeneration =
    DatasetGeneration(date, Freshness.ARTIFACT_DATE, false, dateMillis, null, false, false, dates = this)

/** This snapshot with the distrust dates [dates], each a root and the last second it is trusted for. */
internal fun GenerationSnapshot.dated(vararg dates: Pair<FixtureCert, Long>): GenerationSnapshot =
    GenerationSnapshot(generationEpoch, datasets + (Dataset.DISTRUST_AFTER to distrustFile(*dates).generation()))

/** A date every fixture certificate was issued after. */
internal const val PAST: Long = 1_700_000_000

/** This snapshot with each of [roots] distrusted for every fixture certificate. */
internal fun GenerationSnapshot.distrusting(vararg roots: FixtureCert): GenerationSnapshot =
    dated(*roots.map { it to PAST }.toTypedArray())
