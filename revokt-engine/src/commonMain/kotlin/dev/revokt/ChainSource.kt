// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/** Where the reported path came from (spec §4). Growable. */
public enum class ChainSource {
    /** A platform-verified chain, trusted without re-verification: §5.1 step 4, or `EvaluationRequest.verifiedPath`. */
    PLATFORM,

    /** Rebuilt by revokt's walker from the presented certificates and the anchors. */
    RECONSTRUCTED,

    /**
     * (M2) Paths from both a `PLATFORM` chain and the re-walk: the platform's chain carried an L1/L2 hit, so decision
     * step 5's walk ran as the re-walk (onecrl.md §4) and found a path besides the platform's; the reported path is
     * either's.
     */
    MIXED,
}
