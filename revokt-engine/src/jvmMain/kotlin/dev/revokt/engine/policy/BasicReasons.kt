// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.policy

import dev.revokt.Rule
import java.security.cert.CertPathValidatorException.BasicReason

/**
 * The per-rule reason of the `CertPathValidatorException` a rejection carries as its cause (spec §4), total over
 * `Rule.entries`: `REVOKED` for `REVOKED`, `DENYLIST`, `ONECRL` and `CRLSET`, `UNSPECIFIED` for `DISTRUST_CONDITION`,
 * `DISTRUST_AFTER` and `CT_NOT_MET`, and `UNDETERMINED_REVOCATION_STATUS` for every unevaluable, non-answer and data-quality rule, so a `NO_DATA`, budget or
 * `STRICT` rejection is never triaged as a revocation. A rule added in a minor declares its reason with its row.
 */
internal fun Rule.basicReason(): BasicReason =
    when (this) {
        Rule.REVOKED, Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET -> BasicReason.REVOKED

        Rule.DISTRUST_CONDITION, Rule.DISTRUST_AFTER, Rule.CT_NOT_MET -> BasicReason.UNSPECIFIED

        Rule.PATH_BUDGET_EXCEEDED, Rule.NO_DATA, Rule.ENGINE_ERROR, Rule.PARSE_FAILED, Rule.NO_ISSUER, Rule.NOT_DER,
        Rule.DISTRUST_CONDITION_UNCHECKED, Rule.DISTRUST_AFTER_UNCHECKED, Rule.NOT_ENROLLED, Rule.NO_SCTS,
        Rule.NOT_COVERED, Rule.ISSUER_UNKNOWN_TO_MOZILLA, Rule.MTC_UNCHECKED, Rule.CT_UNVERIFIED, Rule.CT_LIST_UNUSABLE,
        Rule.STALE,
        -> BasicReason.UNDETERMINED_REVOCATION_STATUS
    }
