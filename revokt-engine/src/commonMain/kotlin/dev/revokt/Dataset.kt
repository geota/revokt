// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * A dataset a policy can require (spec §4). Growable: M3 adds `CT_LOGS`, M4 `DISTRUST`. A new dataset never joins a
 * preset's `requiredDatasets` or staleness map within a major, so neither preset requires or ages [INTERMEDIATES],
 * [ONECRL], [CRLSET] or [DENYLIST] (onecrl.md §1, intermediates.md, crlset.md).
 */
public enum class Dataset {
    CRLITE,
    INTERMEDIATES,
    ONECRL,
    CRLSET,
    DENYLIST,
}
