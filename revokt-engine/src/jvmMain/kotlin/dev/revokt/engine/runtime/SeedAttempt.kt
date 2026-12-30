// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.engine.seed.PassedHeader
import dev.revokt.engine.seed.SeedRead

/**
 * One `start()` attempt's seed state (spec §4 S bullet, §5.1; #567), immutable and published whole through one volatile
 * reference, so a reader sees one attempt's values together, never two attempts' mixed: the header's result, the sole-seed
 * decisions taken from it, and the reads that attempt's load continues from. A `start()` that throws swaps the whole
 * attempt for [NONE] (a generation it already published stays); the start task, once it has taken its read, keeps only
 * the header's result ([consumed]).
 */
internal data class SeedAttempt(
    /** Whether this attempt has read the seed's header, or found no seed to read; false: none yet, provisional. */
    val headerRead: Boolean = false,
    /** The `seedFormat` the header named; null when it did not pass (absent, unreadable, another channel's). */
    val format: Int? = null,
    /** The header that passed, which this attempt's load continues from ([SeedRead]'s one archive); null once taken. */
    val header: PassedHeader? = null,
    /** `start()`'s decode read, which the start task's parts then share; null when `start()` decoded nothing, or taken. */
    val read: SeedRead? = null,
    /** The sole-seed `ENFORCE` configuration for `CRLITE`, and for `ONECRL` (spec §4 S bullet). */
    val soleCrlite: Boolean = false,
    val soleOneCrl: Boolean = false,
    /** Whether the header left `CRLITE`'s seed, and the `ONECRL` part, to `start()`'s own decode. */
    val decodeCrlite: Boolean = false,
    val decodeOneCrl: Boolean = false,
) {
    /**
     * Whether the seed is a local data source of `ONECRL` (spec §4 V, onecrl.md §2): null before this attempt read the
     * header, then whether it named `seedFormat` 2 (an absent or unreadable header is none).
     */
    val carriesOneCrl: Boolean? get() = if (headerRead) format == 2 else null

    /** Whether the header was read and did not pass: no re-run of the store step reads the seed again. */
    val headerFailed: Boolean get() = headerRead && format == null

    /** This attempt once its start task has taken the read: the header's result alone. */
    fun consumed(): SeedAttempt = copy(header = null, read = null)

    companion object {
        /** No attempt yet, or one that threw: the header is unknown again. */
        val NONE = SeedAttempt()
    }
}

/**
 * One cancellation boundary for the commits of `start()`'s decode (spec §4 S bullet, §5.1 outcome (i); #567), of the
 * start task's store step and of `resetStoredData()`'s re-run (B179): the `ONECRL` part's durable writes (its generation
 * file, pointer and `updater.json`) and `CRLITE`'s publish are one unit.
 * [cancelled] (`close()`'s signal, or the read's fatal slot) wins only before the first write of that unit is admitted;
 * once one is, every later write is admitted and `CRLITE` publishes (`start()` then throws `closed` with the data
 * committed (outcome (ii))), as long as each write lands. After one that throws ([failed]; `close()`'s interrupt fails
 * a file write), the unit is incomplete and [cancelled] wins again: nothing more is written, and `CRLITE` does not
 * publish.
 */
internal class CommitBoundary(
    private val cancelled: () -> Boolean,
) {
    private var committed = false
    private var incomplete = false

    /** Whether the step stops: cancelled before any write of the unit was admitted, or once one [failed]. */
    @Synchronized
    fun stopped(): Boolean = !committed && cancelled()

    /** Admits a write of the unit: false once [stopped]; otherwise the unit has begun, and every later write is admitted. */
    @Synchronized
    fun admit(): Boolean = !stopped().also { if (!it && !incomplete) committed = true }

    /** An admitted write threw: the unit stays incomplete. */
    @Synchronized
    fun failed() {
        incomplete = true
        committed = false
    }
}
