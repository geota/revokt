// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * A dataset a policy can require (spec §4). Growable: M3 adds `CT_LOGS`. A new dataset never joins a preset's
 * `requiredDatasets` or staleness map within a major, so neither preset requires or ages [INTERMEDIATES], [ONECRL],
 * [CRLSET], [DENYLIST] or [DISTRUST] (onecrl.md §1, intermediates.md, crlset.md, spec §4.2).
 */
public enum class Dataset {
    CRLITE,
    INTERMEDIATES,
    ONECRL,
    CRLSET,
    DENYLIST,

    /** The dates after which Mozilla's store no longer trusts a root's new certificates, bundled beside the denylist. */
    DISTRUST,
}
