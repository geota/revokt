// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * Why an SCT that could count towards the Certificate Transparency policy has no answer (spec §5.7). Growable, so a `when`
 * over it needs an `else` branch.
 */
internal enum class CtUnjudged {
    /** Its log's key is not P-256, the only kind revokt checks a log's signature with. */
    LOG_KEY,

    /** It is embedded in the leaf, and the issuer, whose key the log signed over, cannot be read. */
    ISSUER,

    /** Its list had already used its signature checks. */
    BUDGET,

    /** The signature verifier does not support the check, or threw. */
    VERIFIER,
}
