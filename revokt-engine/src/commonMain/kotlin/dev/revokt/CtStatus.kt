// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * What the Certificate Transparency check found (spec §5.7 "The decision"). Growable, so a `when` over it needs an `else`
 * branch.
 */
public enum class CtStatus {
    /** The verified SCTs meet the policy. */
    MET,

    /**
     * The SCTs do not meet it, those of the TLS extension included, and would not if every one not judged were good:
     * [Rule.CT_NOT_MET].
     */
    NOT_MET,

    /** There is no log list, or it is too old to use: [Rule.CT_LIST_UNUSABLE]. */
    LIST_UNUSABLE,

    /** They would meet it if those not judged were good: [Rule.CT_UNVERIFIED]. `Finding.Ct.unjudged` says why. */
    SCT_NOT_JUDGED,

    /**
     * Those embedded in the certificate do not meet it, and the caller did not say which came in the TLS extension, as
     * revokt's trust managers never do: [Rule.CT_UNVERIFIED].
     */
    TLS_SCTS_NOT_OBSERVED,
}
