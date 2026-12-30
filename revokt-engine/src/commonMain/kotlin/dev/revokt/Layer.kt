// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * The layer that produces a rule (spec §4). Growable. [DENYLIST] is L1 and
 * [ONECRL] and [CRLSET] are L2, the path layer that tests every certificate of every found path, or the presented ones
 * and the anchors that issued one when a chain has none (onecrl.md §4). [DISTRUST_AFTER] is L5, which tests the root a path ends at (spec §4.2).
 * [CT] is L4, which holds the leaf's SCTs to the Certificate Transparency policy (spec §5.7).
 */
public enum class Layer {
    PATH,
    CRLITE,
    DENYLIST,
    ONECRL,
    CRLSET,
    DISTRUST_AFTER,
    CT,
}
