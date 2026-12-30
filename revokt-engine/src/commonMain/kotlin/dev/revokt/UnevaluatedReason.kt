// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * Why revokt did not evaluate a handshake or a `Revokt.evaluate` call that passed the platform's checks, flow step 1
 * (spec §4 `RevoktCounters.unevaluated`, §5.1). The lifecycle is read first, so `CREATED` is [NOT_STARTED] and `CLOSED` is [CLOSED] under any enforcement. Growable: a
 * `when` over it needs an `else` branch. Persist `name`, never `ordinal`.
 */
public enum class UnevaluatedReason {
    /** The owning `Revokt` is `CREATED`: `start()` has not run. */
    NOT_STARTED,

    /** The owning `Revokt` is `CLOSED`. */
    CLOSED,

    /** `Enforcement.OFF`: steps 2 to 4 do not run. */
    OFF,
}
