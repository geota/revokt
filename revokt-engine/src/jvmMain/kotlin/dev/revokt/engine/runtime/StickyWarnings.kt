// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.RevoktWarning
import dev.revokt.WarningCode
import dev.revokt.engine.seed.SeedLoad

/**
 * The session-sticky warnings (spec §4 `RevoktState.warnings`): one per code and dataset, in the order raised.
 * Replaced whole under the lock, read without it.
 */
internal class StickyWarnings {
    private val lock = Any()

    @Volatile
    var values: List<RevoktWarning> = emptyList()
        private set

    fun add(
        code: WarningCode,
        dataset: Dataset?,
        message: String,
    ) = add(
        RevoktWarning
            .Builder()
            .code(code)
            .dataset(dataset)
            .message(message)
            .build(),
    )

    /**
     * Whether a seed load ended on a fault of the whole archive (absent, or unreadable in its header, structure or
     * identity), which is reported once, as `CRLITE`'s `SEED_UNREADABLE` (onecrl.md §2): `NO_DATA_AT_FLIP` reads it as
     * `ONECRL`'s too, and a `CRLITE` part's own fault never (#567, B174). Session-sticky, as the warnings are.
     */
    @Volatile
    var seedArchiveFault: Boolean = false
        private set

    /** [load]'s warnings, and whether it was a fault of the whole archive ([seedArchiveFault]). */
    fun add(load: SeedLoad) {
        load.warnings.forEach(::add)
        if (load is SeedLoad.Absent || (load as? SeedLoad.Unreadable)?.archive == true) seedArchiveFault = true
    }

    fun add(warning: RevoktWarning) {
        synchronized(lock) {
            if (values.none { it.code == warning.code && it.dataset == warning.dataset }) values = values + warning
        }
    }
}
