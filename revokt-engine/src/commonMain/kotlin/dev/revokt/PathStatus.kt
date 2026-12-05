// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/** The status of a verdict's path finding (spec §4). Growable; M5 adds `NOT_APPLICABLE`. */
public enum class PathStatus {
    FOUND,
    NO_ISSUER,
    PATH_BUDGET_EXCEEDED,
    PARSE_FAILED,
    NOT_WALKED,

    /** The leaf is not strict DER, or no strict-DER path remains where one through a certificate that is not does (spec §5.1). */
    NOT_DER,
}
