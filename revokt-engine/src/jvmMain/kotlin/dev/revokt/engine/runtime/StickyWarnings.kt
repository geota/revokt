// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.RevoktWarning
import dev.revokt.WarningCode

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

    fun add(warning: RevoktWarning) {
        synchronized(lock) {
            if (values.none { it.code == warning.code && it.dataset == warning.dataset }) values = values + warning
        }
    }
}
