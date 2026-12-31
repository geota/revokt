// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * What asked for the verdict of a [RevoktEvent] (spec §4 `RevoktEvent.origin`). Growable: a `when` over it needs an `else`
 * branch. Persist `name`, never `ordinal`.
 */
public enum class EvaluationOrigin {
    /** A trust manager, for a connection: under `ENFORCE` a `Rejected` verdict refused it. */
    TRUST_MANAGER,

    /** A call of `Revokt.evaluate`, which returns the verdict and refuses no connection. */
    DIRECT,
}
