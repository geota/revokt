// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * What the reported path ends in (spec §4, §5.1 invariant), on the evaluation's `DEBUG` line. Growable. [PRELOAD] (M2,
 * §7.4 "The walk") is a preload certificate through which no anchor was reached, a terminal of last resort: its path's
 * `anchorCertSha256` is null.
 */
internal enum class TerminalKind {
    ANCHOR,
    PRELOAD,
}
